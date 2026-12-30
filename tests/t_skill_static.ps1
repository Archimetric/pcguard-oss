. "$PSScriptRoot\lib\testlib.ps1"

# t_skill_static.ps1 - static checks for skills\*\SKILL.md, skills\**\*.ps1 and README.md
# (spec 03-features 5.4 and 13.3). Reads files only, writes nothing.
# PowerShell 5.1 compatible, pure ASCII. Korean expected text is stored as base64 of UTF-8
# and decoded at run time, so this file never contains a non-ASCII byte.

$script:RepoRoot = Split-Path -Parent $PSScriptRoot
$script:SkillsDir = Join-Path $script:RepoRoot 'skills'
$script:ReadmePath = Join-Path $script:RepoRoot 'README.md'
$script:SkillNames = @('check-file', 'check-link', 'quarantine', 'setup', 'explain', 'stats', 'redact')

$script:B64 = @{
    safe        = '7JWI7KCEKOydtOyDgSDsp5Xtm4Qg7JeG7J2MKQ=='
    notguarantee = '7JWI7KCEIOuztOyepeydtCDslYTri5nri4jri6Q='
    st02        = '67O07JesIOyjvOq4sOuKlCDshKDtg53snoXri4jri6QuIOqxsOu2gO2VmOqxsOuCmCDspJHqsITsl5Ag66mI7Law64+EIOyVhOustCDrtojsnbTsnbXsnbQg7JeG6rOgIOuPhOq1rOuPhCDqt7jrjIDroZwg7JO4IOyImCDsnojsirXri4jri6QuIOyDgeuMgOuKlCDtmZTrqbTrp4wg67O06rOgIOy0rOyYgcK367O17IKswrfsoIDsnqXtlZjsp4Ag7JWK7Iq164uI64ukLg=='
    escape      = '66eJ7ZiU7J2EIOuVjCDrspfslrTrgpjripQg67KV'
    cannotblock = '7J20IOuPhOq1rOqwgCDrp4nsp4Ag66q77ZWY64qUIOqygw=='
    student     = '7ZWZ7IOd'
    langexample = 'RW5nbGlzaCDihpIgRW5nbGlzaCwgS29yZWFuIOKGkiBLb3JlYW4='
}

function K([string]$Key) {
    $enc = New-Object System.Text.UTF8Encoding($false, $true)
    return $enc.GetString([Convert]::FromBase64String($script:B64[$Key]))
}

function Read-Utf8Strict([string]$Path) {
    # Returns @{ Exists; Bytes; Text; Error }. Strict UTF-8 decode (throws on invalid bytes).
    $r = @{ Exists = $false; Bytes = $null; Text = $null; Error = $null }
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $r }
    $r.Exists = $true
    try {
        $r.Bytes = [System.IO.File]::ReadAllBytes($Path)
        $enc = New-Object System.Text.UTF8Encoding($false, $true)
        $r.Text = $enc.GetString($r.Bytes)
    } catch {
        $r.Error = $_.Exception.Message
    }
    return $r
}

function Test-HasBom($Bytes) {
    if ($null -eq $Bytes) { return $false }
    return ($Bytes.Length -ge 3 -and $Bytes[0] -eq 0xEF -and $Bytes[1] -eq 0xBB -and $Bytes[2] -eq 0xBF)
}

function Get-FrontMatter([string]$Text) {
    # Returns @{ Ok; Lines } where Lines are the lines between the opening and closing '---'.
    $res = @{ Ok = $false; Lines = @() }
    if ($null -eq $Text) { return $res }
    $lines = $Text -split "`r?`n"
    if ($lines.Count -lt 3) { return $res }
    if ($lines[0] -cne '---') { return $res }
    for ($i = 1; $i -lt $lines.Count; $i++) {
        if ($lines[$i] -ceq '---') {
            $res.Ok = $true
            $res.Lines = @($lines[1..($i - 1)])
            return $res
        }
    }
    return $res
}

function Get-FmValue($FmLines, [string]$Key) {
    # Returns $null when the key is absent, otherwise the inline value plus any indented continuation lines.
    $prefix = $Key + ':'
    for ($i = 0; $i -lt $FmLines.Count; $i++) {
        $line = [string]$FmLines[$i]
        if ($line.StartsWith($prefix, [System.StringComparison]::Ordinal)) {
            $val = $line.Substring($prefix.Length).Trim()
            $j = $i + 1
            while ($j -lt $FmLines.Count -and ([string]$FmLines[$j]).Length -gt 0 -and ([string]$FmLines[$j])[0] -match '\s') {
                $val = $val + ' ' + ([string]$FmLines[$j]).Trim()
                $j++
            }
            return $val.Trim()
        }
    }
    return $null
}

$script:Skills = @{}
foreach ($n in $script:SkillNames) {
    $p = Join-Path $script:SkillsDir ($n + '\SKILL.md')
    $script:Skills[$n] = Read-Utf8Strict $p
}
$script:Readme = Read-Utf8Strict $script:ReadmePath

# Every skill directory that has a SKILL.md (the ones above plus check-repo, check-package and any later one).
$script:AllSkillNames = @()
if (Test-Path -LiteralPath $script:SkillsDir -PathType Container) {
    foreach ($d in (Get-ChildItem -LiteralPath $script:SkillsDir -Directory | Sort-Object Name)) {
        if (Test-Path -LiteralPath (Join-Path $d.FullName 'SKILL.md') -PathType Leaf) { $script:AllSkillNames += $d.Name }
    }
}
$script:AllSkills = @{}
foreach ($n in $script:AllSkillNames) {
    $script:AllSkills[$n] = Read-Utf8Strict (Join-Path $script:SkillsDir ($n + '\SKILL.md'))
}

# The public edition (tools\export-oss.ps1) has README.ko.md and pcguard.defaults.json at its root and its own
# English README; the source tree README.md is the Korean one. README wording checks differ for the two.
$script:IsPublicEdition = ((Test-Path -LiteralPath (Join-Path $script:RepoRoot 'README.ko.md') -PathType Leaf) -and
    (Test-Path -LiteralPath (Join-Path $script:RepoRoot 'pcguard.defaults.json') -PathType Leaf))

function Get-BodyLines([string]$Text) {
    # Lines after the closing '---' of the frontmatter; the whole text when there is no frontmatter.
    $lines = @($Text -split "`r?`n")
    if ($lines.Count -ge 3 -and $lines[0] -ceq '---') {
        for ($i = 1; $i -lt $lines.Count; $i++) {
            if ($lines[$i] -ceq '---') {
                if ($i + 1 -lt $lines.Count) { return @($lines[($i + 1)..($lines.Count - 1)]) }
                return @()
            }
        }
    }
    return $lines
}

# Hangul: syllables U+AC00-U+D7A3, jamo U+1100-U+11FF, compatibility jamo U+3130-U+318F.
# Built from code points so this file stays pure ASCII.
$script:HangulSyllableRx = '[' + [char]0xAC00 + '-' + [char]0xD7A3 + ']'
$script:HangulAnyRx = '[' + [char]0xAC00 + '-' + [char]0xD7A3 + [char]0x1100 + '-' + [char]0x11FF + [char]0x3130 + '-' + [char]0x318F + ']'

function Test-Contains([string]$Text, [string]$Needle) {
    if ($null -eq $Text) { return $false }
    return ($Text.IndexOf($Needle, [System.StringComparison]::Ordinal) -ge 0)
}

function Assert-NoMiss($Miss, [string]$What) {
    $arr = @($Miss)
    Assert-True ($arr.Count -eq 0) ($What + ': ' + ($arr -join '; '))
}

$engineFile = 'powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "${CLAUDE_PLUGIN_ROOT}\engine\'

Invoke-Case 'skills: all listed SKILL.md files exist' {
    $miss = @()
    foreach ($n in $script:SkillNames) {
        if (-not $script:Skills[$n].Exists) { $miss += ('missing skills\' + $n + '\SKILL.md') }
    }
    Assert-NoMiss $miss 'missing files'
}

Invoke-Case 'skills: SKILL.md is strict UTF-8 without BOM' {
    $miss = @()
    foreach ($n in $script:SkillNames) {
        $s = $script:Skills[$n]
        if (-not $s.Exists) { $miss += ($n + ' missing'); continue }
        if ($null -ne $s.Error) { $miss += ($n + ' not valid UTF-8'); continue }
        if (Test-HasBom $s.Bytes) { $miss += ($n + ' has BOM') }
    }
    Assert-NoMiss $miss 'encoding'
}

Invoke-Case 'skills: file starts with a --- YAML frontmatter block' {
    $miss = @()
    foreach ($n in $script:SkillNames) {
        $s = $script:Skills[$n]
        if (-not $s.Exists -or $null -eq $s.Text) { $miss += ($n + ' unreadable'); continue }
        $fm = Get-FrontMatter $s.Text
        if (-not $fm.Ok) { $miss += ($n + ' frontmatter not found') }
    }
    Assert-NoMiss $miss 'frontmatter'
}

Invoke-Case 'skills: frontmatter name equals directory name' {
    $miss = @()
    foreach ($n in $script:SkillNames) {
        $s = $script:Skills[$n]
        if (-not $s.Exists -or $null -eq $s.Text) { $miss += ($n + ' unreadable'); continue }
        $fm = Get-FrontMatter $s.Text
        $v = Get-FmValue $fm.Lines 'name'
        if ($null -eq $v) { $miss += ($n + ' has no name key'); continue }
        if ($v -cne $n) { $miss += ($n + ' name differs from directory') }
    }
    Assert-NoMiss $miss 'name'
}

Invoke-Case 'skills: frontmatter description is not empty' {
    $miss = @()
    foreach ($n in $script:SkillNames) {
        $s = $script:Skills[$n]
        if (-not $s.Exists -or $null -eq $s.Text) { $miss += ($n + ' unreadable'); continue }
        $fm = Get-FrontMatter $s.Text
        $v = Get-FmValue $fm.Lines 'description'
        if ($null -eq $v) { $miss += ($n + ' has no description key'); continue }
        if ([string]::IsNullOrWhiteSpace($v)) { $miss += ($n + ' description empty') }
    }
    Assert-NoMiss $miss 'description'
}

Invoke-Case 'skills: quarantine and setup set disable-model-invocation true' {
    $miss = @()
    foreach ($n in @('quarantine', 'setup')) {
        $s = $script:Skills[$n]
        if (-not $s.Exists -or $null -eq $s.Text) { $miss += ($n + ' unreadable'); continue }
        $fm = Get-FrontMatter $s.Text
        $v = Get-FmValue $fm.Lines 'disable-model-invocation'
        if ($v -cne 'true') { $miss += ($n + ' disable-model-invocation is not true') }
    }
    Assert-NoMiss $miss 'disable-model-invocation'
}

Invoke-Case 'skills: no allowed-tools key in any frontmatter' {
    $miss = @()
    foreach ($n in $script:SkillNames) {
        $s = $script:Skills[$n]
        if (-not $s.Exists -or $null -eq $s.Text) { $miss += ($n + ' unreadable'); continue }
        $fm = Get-FrontMatter $s.Text
        if (-not $fm.Ok) { $miss += ($n + ' frontmatter not found'); continue }
        if ($null -ne (Get-FmValue $fm.Lines 'allowed-tools')) { $miss += ($n + ' has allowed-tools') }
    }
    Assert-NoMiss $miss 'allowed-tools'
}

Invoke-Case 'check-file: body has the engine command line' {
    $t = $script:Skills['check-file'].Text
    Assert-True (Test-Contains $t ($engineFile + 'check-file.ps1" -Path')) 'check-file engine command'
}

Invoke-Case 'check-link: body has the engine command line with -Url and -InputFile' {
    $t = $script:Skills['check-link'].Text
    Assert-True (Test-Contains $t ($engineFile + 'check-link.ps1" -Url')) 'check-link -Url command'
    Assert-True (Test-Contains $t '-InputFile') 'check-link mentions -InputFile'
}

Invoke-Case 'quarantine/setup/stats: body has the script command line' {
    $map = @(
        @('quarantine', 'quarantine.ps1'),
        @('setup', 'setup-check.ps1'),
        @('stats', 'stats.ps1')
    )
    $miss = @()
    foreach ($pair in $map) {
        $n = $pair[0]
        $needle = '-File "${CLAUDE_PLUGIN_ROOT}\skills\' + $n + '\scripts\' + $pair[1] + '"'
        if (-not (Test-Contains $script:Skills[$n].Text $needle)) { $miss += ($n + ' lacks script command for ' + $pair[1]) }
    }
    Assert-NoMiss $miss 'script command'
}

Invoke-Case 'check-file/check-link/check-repo/check-package: result wording, not_checked and prohibitions' {
    $miss = @()
    foreach ($n in @('check-file', 'check-link', 'check-repo', 'check-package')) {
        $t = $script:AllSkills[$n].Text
        if ($null -eq $t) { $miss += ($n + ' unreadable'); continue }
        if (-not (Test-Contains $t (K 'safe'))) { $miss += ($n + ' lacks the Korean safe wording') }
        if (-not (Test-Contains $t (K 'notguarantee'))) { $miss += ($n + ' lacks the Korean no-guarantee wording') }
        if (-not (Test-Contains $t 'Safe (no signs of a problem)')) { $miss += ($n + ' lacks the English safe wording') }
        if (-not (Test-Contains $t 'This result is not a guarantee of safety.')) { $miss += ($n + ' lacks the English no-guarantee wording') }
        if (-not (Test-Contains $t 'not_checked')) { $miss += ($n + ' lacks not_checked') }
        if (-not (Test-Contains $t 'Do not use WebFetch')) { $miss += ($n + ' lacks the English WebFetch prohibition') }
    }
    Assert-NoMiss $miss 'check skills'
}

Invoke-Case 'skills: absolute-rule anchor sentences' {
    $anchors = @(
        @('check-file', 'Do not run the target file.'),
        @('check-link', 'Do not open the link.'),
        @('check-repo', "Do not run the target repository's code or install scripts."),
        @('check-package', 'Do not install, download or run the package.'),
        @('quarantine', 'Do not delete the file.')
    )
    $miss = @()
    foreach ($a in $anchors) {
        $t = $script:AllSkills[$a[0]].Text
        if ($null -eq $t) { $miss += ($a[0] + ' unreadable'); continue }
        if (-not (Test-Contains $t $a[1])) { $miss += ($a[0] + ' lacks the rule-1 sentence: ' + $a[1]) }
    }
    $t = $script:AllSkills['check-repo'].Text
    if (-not (Test-Contains $t ($engineFile + 'check-repo.ps1" -Path'))) { $miss += 'check-repo lacks the engine command line' }
    $t = $script:AllSkills['check-package'].Text
    if (-not (Test-Contains $t ($engineFile + 'check-package.ps1" -Ecosystem'))) { $miss += 'check-package lacks the engine command line' }
    Assert-NoMiss $miss 'absolute rules'
}

Invoke-Case 'skills: no email-shaped text and no C:\Users path in any SKILL.md' {
    $emailRx = '[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}'
    $allowed = 'student.test@example.com'
    $miss = @()
    foreach ($n in $script:SkillNames) {
        $t = $script:Skills[$n].Text
        if ($null -eq $t) { $miss += ($n + ' unreadable'); continue }
        foreach ($m in [regex]::Matches($t, $emailRx)) {
            if ($m.Value -cne $allowed) { $miss += ($n + ' has an email-shaped string'); break }
        }
        if ($t.IndexOf('C:\Users\', [System.StringComparison]::OrdinalIgnoreCase) -ge 0) { $miss += ($n + ' has C:\Users\') }
        if ($t.IndexOf('C:/Users/', [System.StringComparison]::OrdinalIgnoreCase) -ge 0) { $miss += ($n + ' has C:/Users/') }
    }
    Assert-NoMiss $miss 'privacy'
}

Invoke-Case 'setup: block mode, escape command and self-test marker' {
    $t = $script:Skills['setup'].Text
    Assert-True (Test-Contains $t 'onFailure is "block"') 'setup mentions quoted onFailure is block'
    Assert-True (Test-Contains $t '/plugin disable pcguard-oss') 'setup mentions /plugin disable pcguard-oss'
    Assert-True (Test-Contains $t 'PCGUARD-SELFTEST') 'setup mentions PCGUARD-SELFTEST'
    Assert-True (Test-Contains $t '/plugin enable pcguard-oss') 'setup mentions /plugin enable pcguard-oss'
    Assert-True (Test-Contains $t 'How to get unblocked') 'setup has the English escape heading'
    Assert-True (Test-Contains $t (K 'escape')) 'setup has the Korean escape heading'
    Assert-True (Test-Contains $t 'The hook is not working - you are not protected') 'setup has the English self-test-failed heading'
}

Invoke-Case 'stats: fixed share notice (ST-02) appears verbatim (Korean and English)' {
    $t = $script:Skills['stats'].Text
    Assert-True (Test-Contains $t (K 'st02')) 'stats has the Korean ST-02 fixed sentence'
    $en = 'Showing this is optional. Refusing or stopping partway has no consequence for you and does not affect your use of the tool. The other person only looks at the screen and does not photograph, copy or save it.'
    Assert-True (Test-Contains $t $en) 'stats has the English ST-02 fixed sentence'
}

Invoke-Case 'skills ps1: no non-ASCII bytes' {
    $files = @()
    if (Test-Path -LiteralPath $script:SkillsDir -PathType Container) {
        $files = @(Get-ChildItem -LiteralPath $script:SkillsDir -Recurse -File -Filter '*.ps1')
    }
    Assert-True ($files.Count -ge 1) 'at least one skills\**\*.ps1 exists'
    $miss = @()
    foreach ($f in $files) {
        $bytes = [System.IO.File]::ReadAllBytes($f.FullName)
        foreach ($b in $bytes) { if ($b -gt 0x7F) { $miss += ($f.Name + ' has non-ASCII bytes'); break } }
    }
    Assert-NoMiss $miss 'ascii'
}

Invoke-Case 'skills ps1: no deletion, execution or network primitives' {
    $rx = 'Remove-Item|Invoke-Item|Start-Process|Invoke-Expression|\[IO\.File\]::Delete|DownloadString|Invoke-WebRequest|Net\.WebClient'
    $files = @()
    if (Test-Path -LiteralPath $script:SkillsDir -PathType Container) {
        $files = @(Get-ChildItem -LiteralPath $script:SkillsDir -Recurse -File -Filter '*.ps1')
    }
    Assert-True ($files.Count -ge 1) 'at least one skills\**\*.ps1 exists'
    $miss = @()
    foreach ($f in $files) {
        $r = Read-Utf8Strict $f.FullName
        if ($null -eq $r.Text) { $miss += ($f.Name + ' unreadable'); continue }
        if ([regex]::IsMatch($r.Text, $rx)) { $miss += ($f.Name + ' matches a forbidden primitive') }
    }
    Assert-NoMiss $miss 'forbidden primitives'
}

Invoke-Case 'setup-check.ps1: does not contain the self-test marker' {
    $p = Join-Path $script:SkillsDir 'setup\scripts\setup-check.ps1'
    $r = Read-Utf8Strict $p
    Assert-True $r.Exists 'setup-check.ps1 exists'
    Assert-True ($null -ne $r.Text) 'setup-check.ps1 is readable'
    Assert-True (-not (Test-Contains $r.Text 'PCGUARD-SELFTEST')) 'setup-check.ps1 must not contain PCGUARD-SELFTEST'
}

Invoke-Case 'README: escape hatch, limits section and all listed skill call names' {
    $t = $script:Readme.Text
    Assert-True $script:Readme.Exists 'README.md exists'
    Assert-True ($null -ne $t) 'README.md is valid UTF-8'
    Assert-True (Test-Contains $t 'onFailure is "block"') 'README has the quoted onFailure is "block"'
    Assert-True (-not (Test-Contains $t 'onFailure is block')) 'README must not keep the old unquoted onFailure is block'
    $miss = @()
    if ($script:IsPublicEdition) {
        # Public edition: English README.md (the plugin name is filled in at export time) + Korean README.ko.md.
        Assert-True (Test-Contains $t '/plugin disable ') 'README has /plugin disable '
        foreach ($n in $script:SkillNames) {
            if (-not (Test-Contains $t (':' + $n))) { $miss += ('README lacks a call name for ' + $n) }
        }
        $ko = Read-Utf8Strict (Join-Path $script:RepoRoot 'README.ko.md')
        Assert-True ($null -ne $ko.Text) 'README.ko.md is valid UTF-8'
        Assert-True (Test-Contains $ko.Text '/plugin disable ') 'README.ko.md has /plugin disable '
        Assert-True (Test-Contains $ko.Text (K 'escape')) 'README.ko.md has the escape section wording'
    } else {
        Assert-True (Test-Contains $t '/plugin disable pcguard-oss') 'README has /plugin disable pcguard-oss'
        Assert-True (Test-Contains $t (K 'escape')) 'README has the escape section wording'
        Assert-True (Test-Contains $t (K 'cannotblock')) 'README has the limits section wording'
        foreach ($n in $script:SkillNames) {
            if (-not (Test-Contains $t ('/pcguard-oss:' + $n))) { $miss += ('README lacks /pcguard-oss:' + $n) }
        }
    }
    Assert-NoMiss $miss 'call names'
}

Invoke-Case 'L10N-03: no SKILL.md says the student word (all skill folders)' {
    Assert-True ($script:AllSkillNames.Count -ge 8) 'at least eight skill folders have a SKILL.md'
    $word = K 'student'
    $miss = @()
    foreach ($n in $script:AllSkillNames) {
        $s = $script:AllSkills[$n]
        if ($null -eq $s.Text) { $miss += ($n + ' unreadable'); continue }
        if (Test-Contains $s.Text $word) { $miss += ($n + ' still has the student word') }
        # English word: allowed only inside the example address.
        $stripped = $s.Text.Replace('student.test@example.com', '')
        if ([regex]::IsMatch($stripped, '(?i)\bstudents?\b')) { $miss += ($n + ' still has the English word student') }
    }
    Assert-NoMiss $miss 'student word'
}

Invoke-Case 'L10N-03: every SKILL.md tells Claude to answer in the language the user wrote' {
    $arrow = K 'langexample'
    $needles = @(
        'Reply in the language the user wrote in',
        $arrow,
        'only the slash command and its arguments',
        '`lang`'
    )
    $miss = @()
    foreach ($n in $script:AllSkillNames) {
        $s = $script:AllSkills[$n]
        if ($null -eq $s.Text) { $miss += ($n + ' unreadable'); continue }
        foreach ($needle in $needles) {
            if (-not (Test-Contains $s.Text $needle)) { $miss += ($n + ' lacks: ' + $needle) }
        }
        $first = $null
        foreach ($line in (Get-BodyLines $s.Text)) {
            if (([string]$line).StartsWith('## ', [System.StringComparison]::Ordinal)) { $first = [string]$line; break }
        }
        if ($first -cne '## Language') { $miss += ($n + ' first ## heading is not "## Language" (found: ' + [string]$first + ')') }
    }
    Assert-NoMiss $miss 'language instruction'
}

Invoke-Case 'L10N-03: SKILL.md body is English' {
    Assert-True ($script:AllSkillNames.Count -ge 8) 'at least eight skill folders have a SKILL.md'
    $miss = @()
    foreach ($n in $script:AllSkillNames) {
        $s = $script:AllSkills[$n]
        if ($null -eq $s.Text) { $miss += ($n + ' unreadable'); continue }
        $fm = Get-FrontMatter $s.Text
        if (-not $fm.Ok) { $miss += ($n + ' frontmatter not found'); continue }
        foreach ($key in @('description', 'argument-hint')) {
            $v = Get-FmValue $fm.Lines $key
            if ($null -ne $v -and [regex]::IsMatch($v, $script:HangulAnyRx)) { $miss += ($n + ' frontmatter ' + $key + ' contains Hangul') }
        }
        $body = (Get-BodyLines $s.Text) -join "`n"
        $hangul = [regex]::Matches($body, $script:HangulSyllableRx).Count
        $ascii = [regex]::Matches($body, '[A-Za-z]').Count
        $den = $hangul + $ascii
        $ratio = 0.0
        if ($den -gt 0) { $ratio = $hangul / $den }
        if ($ratio -ge 0.20) { $miss += ($n + ' Hangul ratio ' + $ratio.ToString('0.000', [System.Globalization.CultureInfo]::InvariantCulture) + ' (hangul ' + $hangul + ' / ascii letters ' + $ascii + ') is not below 0.20') }
    }
    Assert-NoMiss $miss 'body language'
}

Invoke-Case 'L10N-03: explain tells Claude that rule title/why may be a {ko, en} object' {
    $t = $script:AllSkills['explain'].Text
    Assert-True ($null -ne $t) 'explain SKILL.md readable'
    Assert-True (Test-Contains $t '{ko, en}') 'explain mentions the {ko, en} object'
    Assert-True (Test-Contains $t '`title`') 'explain mentions title'
    Assert-True (Test-Contains $t '`why`') 'explain mentions why'
}

# ---------- redact: command line, anchors and no promise of finding everything ----------

# Alternation of Korean claim words (perfect, completely, without omission, hides all, guarantee).
$script:RedactClaimKo = '7JmE67K9fOyZhOyghHzruaDsp5Dsl4Z866qo65GQIOqwgOugpHzsoITrtoAg6rCA66CkfOuztOyepQ=='
# Korean "does not guarantee", the one negated form that is allowed.
$script:RedactDenyKo = '67O07J6l7ZWY7KeAIOyVig=='
# The words of the Korean section heading.
$script:RedactHeadKo = '6rCc7J247KCV67O0IOqwgOumvA=='

function ConvertFrom-B64Utf8([string]$Value) {
    $enc = New-Object System.Text.UTF8Encoding($false, $true)
    return $enc.GetString([Convert]::FromBase64String($Value))
}

function Get-RedactDocText([string]$Text) {
    # The text about redaction in a document: every '## ' section whose heading names redact (or, in Korean,
    # says it), plus any other line that mentions redact.
    $head = ConvertFrom-B64Utf8 $script:RedactHeadKo
    $inside = $false
    $keep = @()
    foreach ($line in ($Text -split "`r?`n")) {
        if ($line.StartsWith('## ', [System.StringComparison]::Ordinal)) {
            $inside = ($line -match 'redact') -or (Test-Contains $line $head) -or ($line -match '^## 11\.')
        }
        if ($inside -or ($line -match 'redact')) { $keep += $line }
    }
    return ($keep -join "`n")
}

function Get-RedactClaims([string]$Text) {
    # Claim words left after the negated forms ("does not guarantee") are taken out.
    $t = $Text.Replace((ConvertFrom-B64Utf8 $script:RedactDenyKo), '')
    $t = [regex]::Replace($t, '(?i)\b(do(es)? not|cannot|can''t|not|no)( a)? guarantee\w*', '')
    $rx = '(?i)100\s?%|\bperfect\w*|\bguarantee\w*|\bcomplete(ly)? (redact|mask|remov|hid|anonymi)\w*|\bfully (redact|mask|remov|hid|anonymi)\w*|' + (ConvertFrom-B64Utf8 $script:RedactClaimKo)
    return @([regex]::Matches($t, $rx) | ForEach-Object { $_.Value })
}

Invoke-Case 'redact: engine command line, rules and fixed wording' {
    $t = $script:Skills['redact'].Text
    Assert-True (Test-Contains $t ($engineFile + 'redact.ps1" -Path "<path>" -Json')) 'redact engine command'
    Assert-True (Test-Contains $t '-NamesFile "<file>"') 'redact names the list file option'
    Assert-True (Test-Contains $t 'Do not open or read the original file.') 'redact rule-1 sentence'
    Assert-True (Test-Contains $t '150 seconds') 'redact states the time limit'
    Assert-True (Test-Contains $t 'recommend it once before the run') 'redact recommends the name list once'
    Assert-True (Test-Contains $t '`review_spots`') 'redact explains the places to check'
    Assert-True (Test-Contains $t 'Do not offer to read those places') 'redact does not read the places itself'
    Assert-True (Test-Contains $t 'This tool does not guarantee that it finds all personal data.') 'English fixed wording'
    Assert-True (Test-Contains $t (ConvertFrom-B64Utf8 $script:RedactDenyKo)) 'Korean fixed wording'
}

Invoke-Case 'redact: the claim check itself catches claims and allows the denial' {
    Assert-True ((Get-RedactClaims 'It gives a perfect result.').Count -eq 1) 'catches perfect'
    Assert-True ((Get-RedactClaims 'We guarantee it.').Count -eq 1) 'catches guarantee'
    Assert-True ((Get-RedactClaims 'Data is completely hidden, 100%.').Count -eq 2) 'catches completely hidden and 100%'
    Assert-True ((Get-RedactClaims 'This tool does not guarantee that; it is not a guarantee.').Count -eq 0) 'allows the denial'
}

Invoke-Case 'redact: skill and documents never promise that everything is found' {
    $docs = @()
    $docs += , @('skills\redact\SKILL.md', $script:Skills['redact'].Text)
    $rels = @('README.md')
    if ($script:IsPublicEdition) { $rels += 'README.ko.md' }
    else { $rels += @('docs\student-guide.md', 'tools\export-overrides\README.md', 'tools\export-overrides\README.ko.md') }
    foreach ($rel in $rels) {
        $r = Read-Utf8Strict (Join-Path $script:RepoRoot $rel)
        if ($null -eq $r.Text) { continue }   # tools\export-overrides is not part of every copy
        $docs += , @($rel, (Get-RedactDocText $r.Text))
    }
    $miss = @()
    foreach ($d in $docs) {
        if ([string]::IsNullOrWhiteSpace($d[1])) { $miss += ($d[0] + ' has no text about redact'); continue }
        $found = @(Get-RedactClaims $d[1])
        if ($found.Count -gt 0) { $miss += ($d[0] + ' has ' + $found.Count + ' claim word(s)') }
    }
    Assert-NoMiss $miss 'claims'
}

Complete-Tests
