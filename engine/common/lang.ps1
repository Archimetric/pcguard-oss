# lang.ps1 - which language the engine speaks (Windows PowerShell 5.1).
#
# One decision function for every entry point (check-file, check-link,
# check-repo, check-package). The order is:
#   1. environment variable PCGUARD_TEST_LANG is exactly "ko" or "en"  -> that
#      (tests only; it changes the output language and nothing else; any other
#      value, including an empty one, is ignored)
#   2. <home>\config.json   "lang" is exactly "ko" or "en"  -> that
#   3. <plugin root>\pcguard.defaults.json  "lang" is exactly "ko" or "en"  -> that
#      (this file is not part of the private build; the public export adds it)
#   4. otherwise "ko"
# A missing or broken file is skipped without a message. The functions work in
# Constrained Language Mode (cmdlet-based JSON reading only) and never throw.
# This file must stay pure ASCII.

function Get-PcgLangFromFile {
    # Internal: 'ko' / 'en' when the JSON file at Path holds exactly that
    # string in "lang"; $null for a missing file, broken JSON or any other value.
    param([string]$Path)
    try {
        if ([string]::IsNullOrEmpty($Path)) { return $null }
        if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $null }
        $obj = Read-PcgJsonFile -Path $Path
        $value = Get-PcgField -Object $obj -Name 'lang'
        if (($value -is [string]) -and ($value -ceq 'ko')) { return 'ko' }
        if (($value -is [string]) -and ($value -ceq 'en')) { return 'en' }
    } catch { }
    return $null
}

function Get-PcgLang {
    # The output language: 'ko' or 'en'. See the order in the file header.
    $found = $null
    try {
        $t = $env:PCGUARD_TEST_LANG
        if (($t -is [string]) -and ($t -ceq 'ko')) { return 'ko' }
        if (($t -is [string]) -and ($t -ceq 'en')) { return 'en' }
    } catch { }
    try { $found = Get-PcgLangFromFile -Path (Join-Path (Get-PcgHome) 'config.json') } catch { $found = $null }
    if ($null -ne $found) { return $found }
    try { $found = Get-PcgLangFromFile -Path (Join-Path (Get-PcgRoot) 'pcguard.defaults.json') } catch { $found = $null }
    if ($null -ne $found) { return $found }
    return 'ko'
}

function Select-PcgLangText {
    # A rule text field that is either a plain string or { ko, en }: the text of
    # Lang. There is no fallback to the other language: a missing language gives
    # an empty string so that a test notices it (L10N-01).
    param($Value, [string]$Lang)
    if ($null -eq $Value) { return '' }
    if ($Value -is [string]) { return $Value }
    $text = Get-PcgField -Object $Value -Name $Lang
    if (($text -is [string]) -and ($text.Length -gt 0)) { return $text }
    return ''
}
