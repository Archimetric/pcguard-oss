# textscan.ps1 - bounded reads and code patterns (RB) for the repository engine
# (Windows PowerShell 5.1). Loaded by repo.ps1.
#
#   Read-PcgRepoBytes        first N bytes of a file, counted against the total read limit
#   ConvertFrom-PcgRepoBytes BOM-aware decoding, otherwise lenient UTF-8
#   Get-PcgRepoCodeRules     R-CODE-01..07 patterns from rules\repo-rules.json, compiled once
#   Find-PcgRepoCodeInText   first hit per rule in one text (line by line semantics)
#   Invoke-PcgRepoScanFile   one file: magic check, then patterns for code files
#
# Pattern semantics (CONTRACT 1.2): each line is matched on its first 4096
# characters; one rule hits when any of its patterns matches; the same file
# and the same rule give the first hit only. Inside an install-time path a
# hit also raises R-CODE-08 at the same location.
# Speed: a pre-filter copy of every pattern (Multiline) runs over the whole
# text; only the line under a pre-filter match is confirmed with the exact
# line-level pattern. A pattern that times out (200 ms) becomes not_checked.
# This file must stay pure ASCII.

$script:PcgRepoCodeRuleIds = @('R-CODE-01', 'R-CODE-02', 'R-CODE-03', 'R-CODE-04', 'R-CODE-05', 'R-CODE-06', 'R-CODE-07')
$script:PcgRepoCodeCache = $null
$script:PcgRepoLineCap = 4096
$script:PcgRepoNulWindow = 8192
$script:PcgRepoUtf8Lenient = New-Object System.Text.UTF8Encoding($false, $false)
$script:PcgRepoUtf16Le = New-Object System.Text.UnicodeEncoding($false, $false)
$script:PcgRepoUtf16Be = New-Object System.Text.UnicodeEncoding($true, $false)

# Code files that get the pattern check (CONTRACT section 6).
$script:PcgRepoRbExts = @(
    '.js', '.mjs', '.cjs', '.ts', '.jsx', '.tsx', '.py', '.pyw', '.php', '.phtml', '.inc',
    '.sh', '.bash', '.zsh', '.bat', '.cmd', '.ps1', '.psm1', '.rb', '.pl', '.vbs', '.go',
    '.rs', '.cs', '.java', '.gradle', '.kts'
)
$script:PcgRepoRbNames = @('makefile', 'gnumakefile', 'setup.py', 'setup.cfg')

function Get-PcgRepoCodeRules {
    # @( @{ Id; Confirm = Regex[]; Pre = Regex[] } ) for R-CODE-01..07,
    # compiled once (IgnoreCase, CultureInvariant, 200 ms). Throws when a
    # rule has no pattern or a pattern does not compile.
    if ($null -ne $script:PcgRepoCodeCache) { return , $script:PcgRepoCodeCache }
    $rules = Get-PcgRepoRules
    $opts = [System.Text.RegularExpressions.RegexOptions]::IgnoreCase -bor [System.Text.RegularExpressions.RegexOptions]::CultureInvariant
    $preOpts = $opts -bor [System.Text.RegularExpressions.RegexOptions]::Multiline
    $timeout = [TimeSpan]::FromMilliseconds(200)
    $list = @()
    $allTexts = @()
    $combinable = $true
    foreach ($id in $script:PcgRepoCodeRuleIds) {
        $confirm = @()
        $pre = @()
        foreach ($p in @(Get-PcgField -Object $rules[$id] -Name 'patterns')) {
            if ($null -eq $p) { continue }
            $text = [string]$p
            if ($text.Length -eq 0) { continue }
            $confirm += , (New-Object System.Text.RegularExpressions.Regex($text, $opts, $timeout))
            $pre += , (New-Object System.Text.RegularExpressions.Regex($text, $preOpts, $timeout))
            $allTexts += $text
            # Back-references would change meaning inside one combined pattern.
            if ($text -match '\\[1-9]|\\k<|\(\?<?[A-Za-z]') { $combinable = $false }
        }
        if ($confirm.Count -eq 0) { throw ('code rule has no patterns: ' + $id) }
        $list += , @{ Id = $id; Confirm = $confirm; Pre = $pre }
    }
    # One combined pre-filter over every pattern: a text it does not match
    # cannot hit any rule, so the per-pattern work is skipped (speed only).
    $script:PcgRepoCodeAny = $null
    if ($combinable) {
        try {
            $joined = '(?:' + ($allTexts -join ')|(?:') + ')'
            $script:PcgRepoCodeAny = New-Object System.Text.RegularExpressions.Regex($joined, $preOpts, [TimeSpan]::FromMilliseconds(1000))
        } catch { $script:PcgRepoCodeAny = $null }
    }
    $script:PcgRepoCodeCache = $list
    return , $list
}

function Read-PcgRepoBytes {
    # The first Count bytes of the file (shared read). Returns
    # @{ Bytes; Count } or $null (unreadable, or the total read limit hit).
    param($Ctx, $Rec, [long]$Count)
    if ($Ctx.BytesOut) { return $null }
    if ($Count -lt 0) { $Count = 0 }
    if (($Ctx.BytesRead + $Count) -gt $Ctx.MaxTotalBytes) {
        $Ctx.BytesOut = $true
        $Ctx.Truncated = $true
        return $null
    }
    $fs = $null
    $buf = $null
    $got = 0
    try {
        # ::new instead of New-Object: the same objects, much less overhead per file.
        $fs = [System.IO.FileStream]::new($Rec.Full, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        $want = [int][Math]::Min([long]$fs.Length, $Count)
        $buf = [byte[]]::new($want)
        while ($got -lt $want) {
            $n = $fs.Read($buf, $got, $want - $got)
            if ($n -le 0) { break }
            $got += $n
        }
    } catch {
        $Ctx.Counts.FileFail++
        return $null
    } finally {
        if ($null -ne $fs) { $fs.Dispose() }
    }
    $Ctx.BytesRead += $got
    [void]$Ctx.ReadSet.Add($Rec.Rel)
    return @{ Bytes = $buf; Count = $got }
}

function Get-PcgRepoBomKind {
    # Internal: 'utf8', 'utf16le', 'utf16be' or '' from the first bytes.
    param([byte[]]$Bytes, [int]$Count)
    if (($Count -ge 3) -and ($Bytes[0] -eq 0xEF) -and ($Bytes[1] -eq 0xBB) -and ($Bytes[2] -eq 0xBF)) { return 'utf8' }
    if (($Count -ge 2) -and ($Bytes[0] -eq 0xFF) -and ($Bytes[1] -eq 0xFE)) { return 'utf16le' }
    if (($Count -ge 2) -and ($Bytes[0] -eq 0xFE) -and ($Bytes[1] -eq 0xFF)) { return 'utf16be' }
    return ''
}

function ConvertFrom-PcgRepoBytes {
    # Text of the bytes: BOM-aware (UTF-8, UTF-16 LE/BE), otherwise lenient UTF-8.
    param([byte[]]$Bytes, [int]$Count)
    if (($null -eq $Bytes) -or ($Count -le 0)) { return '' }
    switch (Get-PcgRepoBomKind -Bytes $Bytes -Count $Count) {
        'utf8'    { return $script:PcgRepoUtf8Lenient.GetString($Bytes, 3, $Count - 3) }
        'utf16le' { return $script:PcgRepoUtf16Le.GetString($Bytes, 2, $Count - 2) }
        'utf16be' { return $script:PcgRepoUtf16Be.GetString($Bytes, 2, $Count - 2) }
    }
    return $script:PcgRepoUtf8Lenient.GetString($Bytes, 0, $Count)
}

function Test-PcgRepoBinaryBytes {
    # True when a NUL byte appears in the first 8 KB (UTF-16 text with a BOM excepted).
    param([byte[]]$Bytes, [int]$Count)
    if (($null -eq $Bytes) -or ($Count -le 0)) { return $false }
    $kind = Get-PcgRepoBomKind -Bytes $Bytes -Count $Count
    if (($kind -eq 'utf16le') -or ($kind -eq 'utf16be')) { return $false }
    $n = [Math]::Min($Count, $script:PcgRepoNulWindow)
    return ([Array]::IndexOf($Bytes, [byte]0, 0, $n) -ge 0)
}

function Test-PcgRepoRbTarget {
    # True for code files that get the pattern check. Extension-less files
    # with a shebang are decided later from their first bytes.
    param($Rec)
    if ($Rec.Hook) { return $true }
    if ($script:PcgRepoRbExts -ccontains $Rec.Ext) { return $true }
    if ($script:PcgRepoRbNames -ccontains $Rec.LName) { return $true }
    return $false
}

function Get-PcgRepoLineNumber {
    # 1-based line of a character index ('\n' line ends).
    param([string]$Text, [int]$Index)
    if ($Index -le 0) { return 1 }
    if ($Index -gt $Text.Length) { $Index = $Text.Length }
    return ($Text.Substring(0, $Index).Split([char]10).Length)
}

function Get-PcgRepoSnippet {
    # Internal: up to 160 characters of a line around a match.
    param([string]$Line, [int]$Index, [int]$Length)
    $start = [Math]::Max(0, $Index - 40)
    $len = [Math]::Min($Line.Length - $start, [Math]::Max(160, $Length + 40))
    if ($len -gt 160) { $len = 160 }
    if ($len -lt 0) { $len = 0 }
    return $Line.Substring($start, $len).Trim()
}

function Find-PcgRepoFirstLineHit {
    # Internal: first line of Text on which Confirm matches (first 4096
    # characters of the line). The pre-filter only finds candidate lines.
    # Returns @{ Start; Snippet } or $null. Throws on a time-out.
    param([string]$Text, $Pre, $Confirm)
    $pos = 0
    $len = $Text.Length
    while ($pos -lt $len) {
        $m = $Pre.Match($Text, $pos)
        if (-not $m.Success) { return $null }
        $ls = 0
        if ($m.Index -gt 0) { $ls = $Text.LastIndexOf([char]10, $m.Index - 1) + 1 }
        $le = $Text.IndexOf([char]10, $ls)
        if ($le -lt 0) { $le = $len }
        $lineLen = [Math]::Min($le - $ls, $script:PcgRepoLineCap)
        $line = $Text.Substring($ls, $lineLen)
        $cm = $Confirm.Match($line)
        if ($cm.Success) {
            return @{ Start = $ls; Snippet = (Get-PcgRepoSnippet -Line $line -Index $cm.Index -Length $cm.Length) }
        }
        $pos = $le + 1
    }
    return $null
}

function Find-PcgRepoCodeInText {
    # Adds R-CODE-01..07 specs for the first hit of each rule in Text (and
    # R-CODE-08 when InAuto). Rel names the file for de-duplication;
    # Location is 'Rel:<line>' unless FixedLine is given (command strings).
    param($Ctx, [string]$Text, [string]$Rel, [bool]$InAuto, [int]$FixedLine = 0)
    if ([string]::IsNullOrEmpty($Text)) { return }
    $rules = Get-PcgRepoCodeRules
    if ($null -ne $script:PcgRepoCodeAny) {
        $any = $true
        try { $any = $script:PcgRepoCodeAny.IsMatch($Text) } catch { $any = $true }
        if (-not $any) { return }
    }
    $timedOut = $false
    foreach ($rule in $rules) {
        $key = $Rel + '|' + $rule.Id
        if ($Ctx.SpecKeys.Contains($key)) { continue }
        $best = $null
        for ($p = 0; $p -lt $rule.Confirm.Count; $p++) {
            $hit = $null
            try {
                $hit = Find-PcgRepoFirstLineHit -Text $Text -Pre $rule.Pre[$p] -Confirm $rule.Confirm[$p]
            } catch {
                $timedOut = $true
                $hit = $null
            }
            if (($null -ne $hit) -and (($null -eq $best) -or ($hit.Start -lt $best.Start))) { $best = $hit }
        }
        if ($null -eq $best) { continue }
        $line = $FixedLine
        if ($line -le 0) { $line = Get-PcgRepoLineNumber -Text $Text -Index $best.Start }
        $loc = $Rel + ':' + $line
        Add-PcgRepoSpec -Ctx $Ctx -RuleId $rule.Id -Evidence $best.Snippet -Location $loc -Key $key
        if ($InAuto) {
            Add-PcgRepoSpec -Ctx $Ctx -RuleId 'R-CODE-08' -Evidence ($rule.Id + ': ' + $best.Snippet) -Location $loc -Key ($Rel + '|R-CODE-08')
        }
    }
    if ($timedOut -and (-not $Ctx.RegexTimeouts.Contains($Rel))) { $Ctx.RegexTimeouts.Add($Rel) }
}

function Invoke-PcgRepoScanFile {
    # One file of step 2 or 3. Code files: first MaxFileBytes bytes, NUL
    # check, patterns. Other files: a small head for the magic check only.
    # Written for speed (thousands of files in PowerShell 5.1): set lookups
    # and inline byte tests instead of helper calls on the common path.
    param($Ctx, $Rec, [bool]$InAuto)
    [void]$Ctx.Done.Add($Rec.Rel)
    if ($Rec.Size -le 0) { return }
    $target = $InAuto -or $Rec.Hook -or $script:PcgRepoRbExtSet.Contains($Rec.Ext) -or $script:PcgRepoRbNameSet.Contains($Rec.LName)
    if (-not $target) {
        $head = Read-PcgRepoBytes -Ctx $Ctx -Rec $Rec -Count ([long][Math]::Min($Rec.Size, 512))
        if ($null -eq $head) { return }
        if (($head.Count -gt 0) -and ($script:PcgRepoMagicFirst.Contains($head.Bytes[0]) -or ($Rec.Size -gt $script:PcgRepoArchiveMinBytes))) {
            Test-PcgRepoBinMagic -Ctx $Ctx -Rec $Rec -Bytes $head.Bytes -Count $head.Count
        }
        # An extension-less file is a code file only when it starts with a shebang.
        if ($Rec.Ext.Length -ne 0) { return }
        if (-not (($head.Count -ge 2) -and ($head.Bytes[0] -eq 0x23) -and ($head.Bytes[1] -eq 0x21))) { return }
        if ($Rec.Size -le $head.Count) {
            $read = $head
        } else {
            $read = $null
        }
    } else {
        $read = $null
    }
    if ($null -eq $read) {
        $want = $Rec.Size
        if ($want -gt $Ctx.MaxFileBytes) {
            $want = $Ctx.MaxFileBytes
            $Ctx.Counts.Big++
            $Ctx.Truncated = $true
        }
        $read = Read-PcgRepoBytes -Ctx $Ctx -Rec $Rec -Count $want
        if ($null -eq $read) { return }
        if ($target -and ($read.Count -gt 0) -and ($script:PcgRepoMagicFirst.Contains($read.Bytes[0]) -or ($Rec.Size -gt $script:PcgRepoArchiveMinBytes))) {
            Test-PcgRepoBinMagic -Ctx $Ctx -Rec $Rec -Bytes $read.Bytes -Count $read.Count
        }
    }
    $bytes = $read.Bytes
    $count = $read.Count
    if ($count -le 0) { return }
    $b0 = $bytes[0]
    if (($b0 -eq 0xEF) -or ($b0 -eq 0xFF) -or ($b0 -eq 0xFE)) {
        # A byte-order mark is possible: the careful helpers decide.
        if (Test-PcgRepoBinaryBytes -Bytes $bytes -Count $count) { return }
        $text = ConvertFrom-PcgRepoBytes -Bytes $bytes -Count $count
    } else {
        if ([Array]::IndexOf($bytes, [byte]0, 0, [Math]::Min($count, $script:PcgRepoNulWindow)) -ge 0) { return }
        $text = $script:PcgRepoUtf8Lenient.GetString($bytes, 0, $count)
    }
    $text = $text.Replace("`r`n", "`n")
    $isGo = ($Rec.Ext -eq '.go')
    if ($isGo) { Find-PcgRepoLiteGo -Ctx $Ctx -Rec $Rec -Text $text }
    # The combined pre-filter: no candidate anywhere = nothing to confirm.
    if ($null -ne $script:PcgRepoCodeAny) {
        $any = $true
        try { $any = $script:PcgRepoCodeAny.IsMatch($text) } catch { $any = $true }
        if (-not $any) { return }
    }
    Find-PcgRepoCodeInText -Ctx $Ctx -Text $text -Rel $Rec.Rel -InAuto $InAuto
}

$script:PcgRepoRbExtSet = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::Ordinal)
foreach ($PcgRepoX in $script:PcgRepoRbExts) { [void]$script:PcgRepoRbExtSet.Add($PcgRepoX) }
$script:PcgRepoRbNameSet = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::Ordinal)
foreach ($PcgRepoX in $script:PcgRepoRbNames) { [void]$script:PcgRepoRbNameSet.Add($PcgRepoX) }
# First bytes of every executable / archive magic number in bin.ps1 (speed gate only;
# tar is caught by the size gate because its mark sits at offset 257).
$script:PcgRepoMagicFirst = New-Object 'System.Collections.Generic.HashSet[byte]'
foreach ($PcgRepoX in @(0x4D, 0x7F, 0xFE, 0xCE, 0xCF, 0xCA, 0x50, 0x37, 0x52, 0x1F, 0xFD, 0x42)) { [void]$script:PcgRepoMagicFirst.Add([byte]$PcgRepoX) }
