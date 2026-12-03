# script.ps1 - script text patterns (Windows PowerShell 5.1).
#
# Script files (.ps1 .psm1 .bat .cmd .vbs .vbe .js .jse .wsf .hta) are decoded
# as text (BOM aware: UTF-8, UTF-16 LE/BE; otherwise UTF-16 LE when the bytes
# look like it, else lenient UTF-8) from the first MaxReadBytes bytes only.
# The text is matched against the regexes in the "patterns" of F-SCR-01..05
# in rules\file-rules.json; the engine itself holds no pattern. The text is
# only searched, never run.
# Each regex has a match timeout; a timeout becomes a not_checked line.
# This file must stay pure ASCII.

$script:PcgScriptSnippetMax = 100
$script:PcgScriptLineNumberLimit = 16777216

function ConvertFrom-PcgScriptBytes {
    # Internal: bytes -> text, see the encoding rules above.
    param([byte[]]$Bytes)
    $n = $Bytes.Length
    if (($n -ge 3) -and ($Bytes[0] -eq 0xEF) -and ($Bytes[1] -eq 0xBB) -and ($Bytes[2] -eq 0xBF)) {
        return (New-Object System.Text.UTF8Encoding($false, $false)).GetString($Bytes, 3, $n - 3)
    }
    if (($n -ge 2) -and ($Bytes[0] -eq 0xFF) -and ($Bytes[1] -eq 0xFE)) {
        return (New-Object System.Text.UnicodeEncoding($false, $false)).GetString($Bytes, 2, $n - 2)
    }
    if (($n -ge 2) -and ($Bytes[0] -eq 0xFE) -and ($Bytes[1] -eq 0xFF)) {
        return (New-Object System.Text.UnicodeEncoding($true, $false)).GetString($Bytes, 2, $n - 2)
    }
    # UTF-16 LE without BOM: ASCII text then has a NUL at every odd index.
    if (($n -ge 4) -and ($Bytes[1] -eq 0) -and ($Bytes[3] -eq 0) -and ($Bytes[0] -ne 0) -and ($Bytes[2] -ne 0)) {
        return (New-Object System.Text.UnicodeEncoding($false, $false)).GetString($Bytes, 0, $n - ($n % 2))
    }
    return (New-Object System.Text.UTF8Encoding($false, $false)).GetString($Bytes, 0, $n)
}

function Get-PcgScriptLineNumber {
    # Internal: 1-based line of a character index; 0 when the text is too large to count cheaply.
    param([string]$Text, [int]$Index)
    if ($Index -gt $script:PcgScriptLineNumberLimit) { return 0 }
    $line = 1
    $pos = $Text.IndexOf("`n", 0, $Index, [System.StringComparison]::Ordinal)
    while ($pos -ge 0) {
        $line++
        $start = $pos + 1
        if ($start -ge $Index) { break }
        $pos = $Text.IndexOf("`n", $start, $Index - $start, [System.StringComparison]::Ordinal)
    }
    return $line
}

function Get-PcgScriptSnippet {
    # Internal: the matched text with white space runs collapsed, cut and made safe.
    param([string]$Value)
    $v = $Value
    if ($v.Length -gt 400) { $v = $v.Substring(0, 400) }
    $v = [regex]::Replace($v, '\s+', ' ').Trim()
    return (ConvertTo-PcgFileEvidenceText -Text $v -MaxLength $script:PcgScriptSnippetMax)
}

function Invoke-PcgFileStageScript {
    param($Ctx)
    $head = $Ctx.Head
    if ($head.Length -eq 0) { return }
    $text = ConvertFrom-PcgScriptBytes -Bytes $head

    # Script Encoder output (.vbe / .jse) starts with this marker; its content
    # cannot be read without decoding, which the engine does not do.
    if ($text.TrimStart().StartsWith('#@~^', [System.StringComparison]::Ordinal)) {
        Add-PcgFileNotChecked -Ctx $Ctx -Key 'nc.script_encoded'
    }

    $lineLabel = Get-PcgFileText -Ctx $Ctx -Key 'label.line'
    $timedOut = $false
    foreach ($id in $script:PcgFileScriptRuleIds) {
        if (Test-PcgFileTimeUp -Ctx $Ctx) { $timedOut = $true; break }
        foreach ($rx in @($Ctx.Data.ScriptRegex[$id])) {
            $m = $null
            try {
                $m = $rx.Match($text)
            } catch {
                # RegexMatchTimeoutException (or any matcher failure).
                $timedOut = $true
                continue
            }
            if ($m.Success) {
                $line = Get-PcgScriptLineNumber -Text $text -Index $m.Index
                $ev = ''
                if ($line -gt 0) { $ev = Format-PcgFileText -Template $lineLabel -Values @([string]$line) }
                $ev += Get-PcgScriptSnippet -Value $m.Value
                Add-PcgFileFinding -Ctx $Ctx -RuleId $id -Evidence $ev
                break
            }
        }
    }
    if ($timedOut) { Add-PcgFileNotChecked -Ctx $Ctx -Key 'nc.script_timeout' }
}
