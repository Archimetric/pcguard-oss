# ooxml.ps1 - Office Open XML package checks (Windows PowerShell 5.1).
#
# Works on the zip listing that magic.ps1 / zip.ps1 already built
# ($ctx.Extra['ZipListing']). Entry contents are never written anywhere: only
# small relationship parts ('_rels/*.rels', ECMA-376 Part 2 section 9.3) and
# small embedded-object parts are inflated IN MEMORY from their local header
# (PKWARE APPNOTE 4.3.7) with DeflateStream over a MemoryStream, each capped
# in size. Relationship parts are read with an XmlReader that refuses DTDs
# and external resources; embedded parts are only looked at as bytes ('MZ'
# start, or a compound file parsed by ole.ps1 Get-PcgOleEmbeddedInBytes).
#   F-OFF-01  a vbaProject.bin part (VBA project) in the package
#   F-OFF-02  macro-enabled extension (rule patterns)
#   F-OFF-04  relationship of type .../attachedTemplate with TargetMode
#             External and an http(s) target (evidence = defanged address)
#   F-OFF-05  embedded object parts: any part under an 'embeddings/' folder
#             or named oleObject*.bin
#   F-OFF-06  an embedded part named with an executable / installer / script /
#             shortcut extension, starting with 'MZ', or a compound file whose
#             Ole10Native header names such a file (first 20 parts, each at
#             most 1 MiB compressed / 8 MiB inflated; the rest -> not_checked)
# Encrypted, unsupported or broken parts become not_checked, never an exception.
# Sets $ctx.Extra['VbaFound'] = $true when F-OFF-01 is recorded.
# This file must stay pure ASCII.

$script:PcgOoxmlMaxRelsParts = 50
$script:PcgOoxmlMaxRelsBytes = 1048576
$script:PcgOoxmlMaxEmbedParts = 20
$script:PcgOoxmlMaxEmbedComp = [long]1048576
$script:PcgOoxmlMaxEmbedBytes = [long]8388608
$script:PcgOoxmlEmbedRegex = New-Object System.Text.RegularExpressions.Regex('(^|/)embeddings/[^/]|(^|/)oleObject[^/]*\.bin$', ([System.Text.RegularExpressions.RegexOptions]::CultureInvariant -bor [System.Text.RegularExpressions.RegexOptions]::IgnoreCase))
$script:PcgOoxmlLocalSig = [uint32]0x04034b50
$script:PcgOoxmlRelsRegex = New-Object System.Text.RegularExpressions.Regex('(^|/)_rels/[^/]*\.rels$', ([System.Text.RegularExpressions.RegexOptions]::CultureInvariant -bor [System.Text.RegularExpressions.RegexOptions]::IgnoreCase))
$script:PcgOoxmlVbaRegex = New-Object System.Text.RegularExpressions.Regex('(^|/)vbaProject\.bin$', ([System.Text.RegularExpressions.RegexOptions]::CultureInvariant -bor [System.Text.RegularExpressions.RegexOptions]::IgnoreCase))
$script:PcgOoxmlEvidenceMax = 2

function Read-PcgOoxmlPart {
    # Internal: the uncompressed bytes of one small entry, in memory only.
    # Returns @{ Bytes; Problem } where Problem is $null or a message key.
    param($Ctx, $Listing, $Entry, [long]$MaxComp = $script:PcgOoxmlMaxRelsBytes, [long]$MaxUncomp = $script:PcgOoxmlMaxRelsBytes)
    if (($Entry.Flags -band 1) -ne 0) { return @{ Bytes = $null; Problem = 'nc.ooxml_rels_encrypted' } }
    if (($Entry.Method -ne 0) -and ($Entry.Method -ne 8)) { return @{ Bytes = $null; Problem = 'nc.ooxml_rels_broken' } }
    if (([long]$Entry.Uncomp -gt $MaxUncomp) -or ([long]$Entry.Comp -gt $MaxComp)) { return @{ Bytes = $null; Problem = 'nc.ooxml_rels_cap' } }
    $off = [long]$Entry.Local + [long]$Listing.Shift
    $hdr = Get-PcgFileRange -Ctx $Ctx -Offset $off -Count 30
    if (($null -eq $hdr) -or ([System.BitConverter]::ToUInt32($hdr, 0) -ne $script:PcgOoxmlLocalSig)) { return @{ Bytes = $null; Problem = 'nc.ooxml_rels_broken' } }
    $dataStart = $off + 30 + [long][System.BitConverter]::ToUInt16($hdr, 26) + [long][System.BitConverter]::ToUInt16($hdr, 28)
    $raw = Get-PcgFileRange -Ctx $Ctx -Offset $dataStart -Count ([long]$Entry.Comp)
    if ($null -eq $raw) { return @{ Bytes = $null; Problem = 'nc.ooxml_rels_broken' } }
    if ($Entry.Method -eq 0) { return @{ Bytes = $raw; Problem = $null } }

    $src = New-Object System.IO.MemoryStream(, $raw)
    $inflater = $null
    $dst = New-Object System.IO.MemoryStream
    try {
        $inflater = New-Object System.IO.Compression.DeflateStream($src, [System.IO.Compression.CompressionMode]::Decompress)
        $buf = New-Object byte[] 65536
        $total = [long]0
        while ($true) {
            $n = $inflater.Read($buf, 0, $buf.Length)
            if ($n -le 0) { break }
            $total += $n
            if ($total -gt $MaxUncomp) { return @{ Bytes = $null; Problem = 'nc.ooxml_rels_cap' } }
            $dst.Write($buf, 0, $n)
        }
        return @{ Bytes = $dst.ToArray(); Problem = $null }
    } catch {
        return @{ Bytes = $null; Problem = 'nc.ooxml_rels_broken' }
    } finally {
        if ($null -ne $inflater) { $inflater.Dispose() }
        $src.Dispose()
        $dst.Dispose()
    }
}

function Get-PcgOoxmlExternalTemplates {
    # Internal: http(s) targets of external attachedTemplate relationships in
    # one .rels part. Returns @{ Targets (string[]); Broken }.
    param([byte[]]$Bytes)
    $targets = @()
    $settings = New-Object System.Xml.XmlReaderSettings
    $settings.DtdProcessing = [System.Xml.DtdProcessing]::Prohibit
    $settings.XmlResolver = $null
    $settings.MaxCharactersInDocument = [long]$script:PcgOoxmlMaxRelsBytes * 2
    $settings.IgnoreComments = $true
    $settings.IgnoreProcessingInstructions = $true
    $ms = New-Object System.IO.MemoryStream(, $Bytes)
    $reader = $null
    try {
        $reader = [System.Xml.XmlReader]::Create($ms, $settings)
        while ($reader.Read()) {
            if (($reader.NodeType -ne [System.Xml.XmlNodeType]::Element) -or ($reader.LocalName -cne 'Relationship')) { continue }
            $type = [string]$reader.GetAttribute('Type')
            $mode = [string]$reader.GetAttribute('TargetMode')
            $target = ([string]$reader.GetAttribute('Target')).Trim()
            if (-not $type.EndsWith('/attachedTemplate', [System.StringComparison]::OrdinalIgnoreCase)) { continue }
            if (-not [string]::Equals($mode, 'External', [System.StringComparison]::OrdinalIgnoreCase)) { continue }
            if ($target -match '^(?i)https?://') { $targets += $target }
        }
        return @{ Targets = $targets; Broken = $false }
    } catch {
        return @{ Targets = $targets; Broken = $true }
    } finally {
        if ($null -ne $reader) { $reader.Dispose() }
        $ms.Dispose()
    }
}

function Invoke-PcgFileStageOoxml {
    param($Ctx)
    Add-PcgFileMacroExtFinding -Ctx $Ctx
    $listing = Get-PcgZipListing -Ctx $Ctx
    $entryLabel = Get-PcgFileText -Ctx $Ctx -Key 'label.entry'

    # VBA project part.
    $vba = @()
    foreach ($e in $listing.Entries) {
        if ((-not $e.IsDir) -and $script:PcgOoxmlVbaRegex.IsMatch([string]$e.Name)) { $vba += , $e }
    }
    if ($vba.Count -gt 0) {
        $Ctx.Extra['VbaFound'] = $true
        $names = @()
        foreach ($e in ($vba | Select-Object -First $script:PcgOoxmlEvidenceMax)) { $names += (ConvertTo-PcgSafeText -Text ([string]$e.Name) -MaxLength 60) }
        $ev = $entryLabel + ($names -join ', ')
        if ($vba.Count -gt $names.Count) {
            $ev += Format-PcgFileText -Template (Get-PcgFileText -Ctx $Ctx -Key 'label.more') -Values @([string]($vba.Count - $names.Count))
        }
        Add-PcgFileFinding -Ctx $Ctx -RuleId 'F-OFF-01' -Evidence $ev
    }

    # Relationship parts: settings rels first (where attachedTemplate lives), then the rest.
    $first = @()
    $rest = @()
    foreach ($e in $listing.Entries) {
        if ($e.IsDir) { continue }
        $n = [string]$e.Name
        if (-not $script:PcgOoxmlRelsRegex.IsMatch($n)) { continue }
        if ($n.EndsWith('settings.xml.rels', [System.StringComparison]::OrdinalIgnoreCase)) { $first += , $e } else { $rest += , $e }
    }
    $parts = @($first + $rest)
    if ($parts.Count -gt $script:PcgOoxmlMaxRelsParts) {
        Add-PcgFileNotChecked -Ctx $Ctx -Key 'nc.ooxml_rels_many' -Values @([string]$script:PcgOoxmlMaxRelsParts)
        $parts = @($parts | Select-Object -First $script:PcgOoxmlMaxRelsParts)
    }
    $found = @()
    foreach ($e in $parts) {
        if (Test-PcgFileTimeUp -Ctx $Ctx) {
            $Ctx.Truncated = $true
            Add-PcgFileNotChecked -Ctx $Ctx -Key 'nc.ooxml_rels_time'
            break
        }
        $r = Read-PcgOoxmlPart -Ctx $Ctx -Listing $listing -Entry $e
        if ($null -ne $r.Problem) { Add-PcgFileNotChecked -Ctx $Ctx -Key $r.Problem; continue }
        $t = Get-PcgOoxmlExternalTemplates -Bytes $r.Bytes
        if ($t.Broken) { Add-PcgFileNotChecked -Ctx $Ctx -Key 'nc.ooxml_rels_broken' }
        foreach ($u in @($t.Targets)) { if ($found -cnotcontains $u) { $found += $u } }
    }
    if ($found.Count -gt 0) {
        $shown = @()
        foreach ($u in ($found | Select-Object -First $script:PcgOoxmlEvidenceMax)) { $shown += (ConvertTo-PcgFileEvidenceText -Text $u -MaxLength 80) }
        $ev = (Get-PcgFileText -Ctx $Ctx -Key 'label.template') + ($shown -join ', ')
        if ($found.Count -gt $shown.Count) {
            $ev += Format-PcgFileText -Template (Get-PcgFileText -Ctx $Ctx -Key 'label.more') -Values @([string]($found.Count - $shown.Count))
        }
        Add-PcgFileFinding -Ctx $Ctx -RuleId 'F-OFF-04' -Evidence $ev
    }

    Invoke-PcgOoxmlEmbedded -Ctx $Ctx -Listing $listing
}

function Invoke-PcgOoxmlEmbedded {
    # Internal: F-OFF-05 / F-OFF-06 for embedded object parts.
    param($Ctx, $Listing)
    $parts = @()
    foreach ($e in $Listing.Entries) {
        if ((-not $e.IsDir) -and $script:PcgOoxmlEmbedRegex.IsMatch([string]$e.Name)) { $parts += , $e }
    }
    if ($parts.Count -eq 0) { return }
    $risky = @()
    $unread = 0
    $capped = $false
    $inspected = 0
    foreach ($e in $parts) {
        if (($inspected -ge $script:PcgOoxmlMaxEmbedParts) -or (Test-PcgFileTimeUp -Ctx $Ctx)) {
            $capped = $true
            $unread += ($parts.Count - $inspected)
            break
        }
        $inspected++
        $name = [string]$e.Name
        $label = ConvertTo-PcgSafeText -Text $name -MaxLength 60
        if ((Get-PcgOleRunnableExt -Ctx $Ctx -Name $name).Length -gt 0) {
            $risky += ((Get-PcgFileText -Ctx $Ctx -Key 'label.embedded_file') + $label)
            continue
        }
        $r = Read-PcgOoxmlPart -Ctx $Ctx -Listing $Listing -Entry $e -MaxComp $script:PcgOoxmlMaxEmbedComp -MaxUncomp $script:PcgOoxmlMaxEmbedBytes
        if (($null -ne $r.Problem) -or ($null -eq $r.Bytes)) { $unread++; continue }
        $b = [byte[]]$r.Bytes
        if (($b.Length -ge 2) -and ($b[0] -eq 0x4D) -and ($b[1] -eq 0x5A)) {
            $risky += ((Get-PcgFileText -Ctx $Ctx -Key 'label.embedded_mz') + ' (' + $label + ')')
            continue
        }
        if (-not (Test-PcgFileBytesAt -Bytes $b -Offset 0 -Expected @(0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1))) { $unread++; continue }
        $rep = Get-PcgOleEmbeddedInBytes -Ctx $Ctx -Bytes $b
        if ($null -eq $rep) { $unread++; continue }
        foreach ($x in @($rep.Risky)) { $risky += ($x + ' / ' + $label) }
        if ((@($rep.Risky).Count -eq 0) -and (($rep.Unread -gt 0) -or ($rep.Objects.Count -eq 0) -or $rep.Capped)) { $unread++ }
    }
    $names = @($parts | ForEach-Object { [string]$_.Name })
    Add-PcgFileEmbeddedFindings -Ctx $Ctx -Count $parts.Count -Names $names -Risky $risky -Unread $unread -Capped $capped
}
