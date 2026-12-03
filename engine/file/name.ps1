# name.ps1 - file name checks (Windows PowerShell 5.1).
#
# Works on the name only, so it also runs for files that cannot be read.
#   F-EXT-02  bidi / invisible control characters anywhere in the name
#   F-EXT-04  last extension is in rules\lists\risky-extensions.json
#   F-EXT-01  a document/media extension directly before a risky extension
#   F-EXT-05  a run of blank characters directly before the last extension
# The helpers are shared with the zip stage, which calls them for up to
# 20000 names, so they rely on precompiled regexes instead of loops.
# This file must stay pure ASCII; non-ASCII code points are built from [char] values.

$script:PcgFileBlankRunMin = 3

function New-PcgFileCharClassRegex {
    # Internal: a regex matching one character of the given code points /
    # ranges. Each item is an int (one code point) or @(first, last).
    param([object[]]$Items, [string]$Suffix = '')
    # Regex escapes are assembled from pieces ('\' + 'u' + hex) so that the
    # source never holds a literal backslash-u sequence.
    $bs = [string][char]92
    $cls = ''
    foreach ($it in $Items) {
        if ($it -is [System.Array]) {
            $cls += $bs + 'u' + ('{0:X4}' -f [int]$it[0]) + '-' + $bs + 'u' + ('{0:X4}' -f [int]$it[1])
        } else {
            $cls += $bs + 'u' + ('{0:X4}' -f [int]$it)
        }
    }
    $opts = [System.Text.RegularExpressions.RegexOptions]::CultureInvariant
    return (New-Object System.Text.RegularExpressions.Regex(('[' + $cls + ']' + $Suffix), $opts))
}

# Characters that reorder or hide text: C0/C1 controls, DEL, the zero-width
# characters U+200B-U+200D (ZWSP, ZWNJ, ZWJ), LRM, RLM, bidi
# embeddings/overrides/isolates, word joiner and invisible operators, Arabic
# letter mark, soft hyphen, BOM. FC-04 names U+200B-U+200D, U+2060 and U+FEFF
# explicitly; ZWNJ/ZWJ are in although emoji sequences use them, because the
# spec ranks a hidden character in a file name above that convenience.
$script:PcgFileHiddenRegex = New-PcgFileCharClassRegex -Items @(
    , @(0x00, 0x1F)
    , @(0x7F, 0x9F)
    0x00AD, 0x061C
    , @(0x200B, 0x200F)
    , @(0x202A, 0x202E)
    , @(0x2060, 0x2064)
    , @(0x2066, 0x2069)
    0xFEFF
)

# Characters that look like empty space: white space plus Hangul fillers and
# the braille blank.
$script:PcgFileBlankClass = '\s' + [string][char]0x3164 + [string][char]0x115F + [string][char]0x1160 + [string][char]0xFFA0 + [string][char]0x2800
$script:PcgFileBlankRunRegex = New-Object System.Text.RegularExpressions.Regex(('[' + $script:PcgFileBlankClass + ']+\z'), [System.Text.RegularExpressions.RegexOptions]::CultureInvariant)
$script:PcgFileBlankAnyRegex = New-Object System.Text.RegularExpressions.Regex(('[' + $script:PcgFileBlankClass + ']+'), [System.Text.RegularExpressions.RegexOptions]::CultureInvariant)

function Get-PcgFileHiddenChars {
    # Distinct hidden/bidi code points of Text as 'U+XXXX' strings, in order.
    param([AllowEmptyString()][string]$Text)
    $out = @()
    if ([string]::IsNullOrEmpty($Text)) { return , $out }
    foreach ($m in $script:PcgFileHiddenRegex.Matches($Text)) {
        $u = 'U+' + ('{0:X4}' -f [int]$m.Value[0])
        if ($out -cnotcontains $u) { $out += $u }
    }
    return , $out
}

function Test-PcgFileNameDisguise {
    # Name checks shared by the name stage and the zip stage. Returns
    # @{ Hidden = string[]; DoubleExt = bool; InnerExt; Ext; BlankRun = int; Risky = bool; Group }
    param($Ctx, [AllowEmptyString()][string]$Name)
    $ext = Get-PcgFileExtension -Name $Name
    $base = $Name
    if ($ext.Length -gt 0) { $base = $Name.Substring(0, $Name.Length - $ext.Length) }

    $risky = $Ctx.Data.Risky
    $group = $null
    $isRisky = $false
    if (($ext.Length -gt 0) -and $risky.ContainsKey($ext)) {
        $isRisky = $true
        $group = $risky[$ext]
    }

    $run = 0
    if ($ext.Length -gt 0) {
        $m = $script:PcgFileBlankRunRegex.Match($base)
        if ($m.Success) { $run = $m.Length }
    }

    $inner = ''
    $double = $false
    if ($isRisky) {
        # The extension a person sees in front of the real one, with blanks
        # and hidden characters taken out ('report.pdf   .exe' -> '.pdf').
        $clean = $script:PcgFileHiddenRegex.Replace($script:PcgFileBlankAnyRegex.Replace($base, ''), '')
        $inner = Get-PcgFileExtension -Name $clean
        if (Get-PcgFileDecoyMatch -Ext $inner -Regexes $Ctx.Data.DecoyRegex) { $double = $true }
    }

    $hidden = @()
    if ($script:PcgFileHiddenRegex.IsMatch($Name)) { $hidden = Get-PcgFileHiddenChars -Text $Name }

    return @{
        Hidden    = $hidden
        DoubleExt = $double
        InnerExt  = $inner
        Ext       = $ext
        BlankRun  = $run
        Risky     = $isRisky
        Group     = $group
    }
}

function Invoke-PcgFileStageName {
    param($Ctx)
    $name = [string]$Ctx.Name
    $r = Test-PcgFileNameDisguise -Ctx $Ctx -Name $name
    $safeName = ConvertTo-PcgSafeText -Text $name -MaxLength 120
    $safeExt = ConvertTo-PcgSafeText -Text $r.Ext -MaxLength 30

    if ($r.Hidden.Count -gt 0) {
        $ev = (Get-PcgFileText -Ctx $Ctx -Key 'label.name') + $safeName + ' / ' +
              (Get-PcgFileText -Ctx $Ctx -Key 'label.hidden_chars') + ($r.Hidden -join ', ')
        Add-PcgFileFinding -Ctx $Ctx -RuleId 'F-EXT-02' -Evidence $ev
    }
    if ($r.Risky) {
        $ev = (Get-PcgFileText -Ctx $Ctx -Key 'label.ext') + $safeExt + ' (' + (Get-PcgFileText -Ctx $Ctx -Key ('group.' + $r.Group)) + ')'
        Add-PcgFileFinding -Ctx $Ctx -RuleId 'F-EXT-04' -Evidence $ev
    }
    if ($r.DoubleExt) {
        $ev = (Get-PcgFileText -Ctx $Ctx -Key 'label.visible_ext') + (ConvertTo-PcgSafeText -Text $r.InnerExt -MaxLength 30) + ' / ' +
              (Get-PcgFileText -Ctx $Ctx -Key 'label.real_ext') + $safeExt
        Add-PcgFileFinding -Ctx $Ctx -RuleId 'F-EXT-01' -Evidence $ev
    }
    if ($r.BlankRun -ge $script:PcgFileBlankRunMin) {
        $ev = (Get-PcgFileText -Ctx $Ctx -Key 'label.blank_run') + $r.BlankRun + ' / ' +
              (Get-PcgFileText -Ctx $Ctx -Key 'label.real_ext') + $safeExt
        Add-PcgFileFinding -Ctx $Ctx -RuleId 'F-EXT-05' -Evidence $ev
    }
}
