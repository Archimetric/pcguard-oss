# auto.ps1 - install-time entry points (RA, R-AUTO-01..06) for the repository
# engine (Windows PowerShell 5.1). Loaded by repo.ps1.
#
#   Get-PcgRepoAutoSourceKind  which install-time source a file is (needs reading)
#   Invoke-PcgRepoAutoByName   git hooks (R-AUTO-05) and install helper scripts (R-AUTO-06)
#   Invoke-PcgRepoAutoSource   package.json, setup.py, pyproject.toml, setup.cfg, composer.json
#   Get-PcgRepoCommandFiles    relative script files a command line names directly
#
# Every entry point adds one auto_run item { ecosystem, file, line, hook_name,
# summary } and one R-AUTO finding. Install-time command strings are matched
# against the code patterns (R-CODE-01..07 + R-CODE-08), and the files they
# name are queued as install-time files (step 2). setup.py, git hooks,
# .py files inside backend-path and R-AUTO-06 scripts are install-time files
# themselves. Nothing named here is ever run.
# This file must stay pure ASCII.

$script:PcgRepoNpmHooks = @('preinstall', 'install', 'postinstall', 'prepare', 'prepack')
$script:PcgRepoComposerHooks = @('pre-install-cmd', 'post-install-cmd', 'pre-update-cmd', 'post-update-cmd', 'post-autoload-dump')
$script:PcgRepoStandardBackends = @(
    'setuptools.build_meta', 'setuptools.build_meta:__legacy__', 'flit_core.buildapi', 'hatchling.build',
    'poetry.core.masonry.api', 'pdm.backend', 'pdm.pep517.api', 'maturin', 'scikit_build_core.build',
    'mesonpy', 'sipbuild.api', 'whey'
)
$script:PcgRepoInstallScriptExts = @('.sh', '.bat', '.cmd', '.ps1')
# Script extensions a command line can name directly.
$script:PcgRepoCommandFileRegex = New-Object System.Text.RegularExpressions.Regex(
    '\.(js|mjs|cjs|ts|mts|cts|jsx|tsx|py|pyw|sh|bash|zsh|php|phtml|ps1|psm1|bat|cmd|rb|pl|vbs)$',
    [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
# setup.py top-level code that runs processes, uses the network or decodes data.
$script:PcgRepoSetupRiskRegex = New-Object System.Text.RegularExpressions.Regex(
    '\b(subprocess|socket|urllib\d?|requests|base64)\b|\bos\.(system|popen)\b|\bhttp\.client\b|\b(exec|eval)\s*\(|__import__')
$script:PcgRepoCmdclassRegex = New-Object System.Text.RegularExpressions.Regex('\bcmdclass\b')

function Get-PcgRepoAutoSourceKind {
    param($Rec)
    if ($Rec.Hook) { return $null }
    switch ($Rec.LName) {
        'package.json'   { return 'npm' }
        'setup.py'       { return 'setup.py' }
        'pyproject.toml' { return 'pyproject' }
        'setup.cfg'      { return 'setup.cfg' }
        'composer.json'  { return 'composer' }
    }
    return $null
}

function ConvertTo-PcgRepoSummary {
    # Internal: 200 safe characters with URLs defanged.
    param([AllowNull()][string]$Text)
    return (ConvertTo-PcgSafeText -Text (ConvertTo-PcgRepoDefangedText -Text ([string]$Text).Trim()) -MaxLength 200)
}

function Add-PcgRepoAutoRun {
    # One auto_run item plus its R-AUTO finding.
    param($Ctx, [string]$RuleId, [string]$Ecosystem, [string]$Rel, [int]$Line, [string]$Hook, [string]$Summary, [string]$Evidence)
    if ($Line -lt 1) { $Line = 1 }
    $Ctx.AutoRun.Add([ordered]@{
        ecosystem = $Ecosystem
        file      = (ConvertTo-PcgSafeText -Text $Rel -MaxLength 200)
        line      = [int]$Line
        hook_name = (ConvertTo-PcgSafeText -Text $Hook -MaxLength 100)
        summary   = (ConvertTo-PcgRepoSummary -Text $Summary)
    })
    Add-PcgRepoSpec -Ctx $Ctx -RuleId $RuleId -Evidence $Evidence -Location ($Rel + ':' + $Line)
}

function Get-PcgRepoParentRel {
    param([string]$Rel)
    $i = $Rel.LastIndexOf('/')
    if ($i -lt 0) { return '' }
    return $Rel.Substring(0, $i)
}

function Resolve-PcgRepoRelPath {
    # Joins a relative path to a folder inside the repository, resolving '.'
    # and '..'. $null when the result leaves the repository.
    param([string]$BaseRel, [string]$Path)
    $p = $Path.Replace('\', '/')
    if ($p.StartsWith('/') -or ($p -match '^[A-Za-z]:')) { return $null }
    $parts = New-Object 'System.Collections.Generic.List[string]'
    if ($BaseRel.Length -gt 0) { foreach ($s in $BaseRel.Split('/')) { if ($s.Length -gt 0) { $parts.Add($s) } } }
    foreach ($s in $p.Split('/')) {
        if (($s.Length -eq 0) -or ($s -eq '.')) { continue }
        if ($s -eq '..') {
            if ($parts.Count -eq 0) { return $null }
            $parts.RemoveAt($parts.Count - 1)
            continue
        }
        $parts.Add($s)
    }
    if ($parts.Count -eq 0) { return $null }
    return ($parts.ToArray() -join '/')
}

function Get-PcgRepoCommandFiles {
    # Relative script files a command line names directly (for example the
    # script given to an interpreter, or ./x.sh). Returns repository-relative
    # paths ('/' separated); existence is checked by the caller.
    param([string]$Command, [string]$BaseRel)
    $out = @()
    if ([string]::IsNullOrEmpty($Command)) { return , $out }
    foreach ($m in [regex]::Matches($Command, '"([^"]*)"|''([^'']*)''|([^\s"''&|;<>()]+)')) {
        $t = $m.Groups[1].Value + $m.Groups[2].Value + $m.Groups[3].Value
        $t = $t.Trim()
        if ($t.Length -eq 0) { continue }
        if ($t.StartsWith('-') -or $t.StartsWith('$') -or $t.StartsWith('%') -or ($t.IndexOf('://') -ge 0)) { continue }
        if ($t.StartsWith('@')) { $t = $t.Substring(1) }
        $eq = $t.IndexOf('=')
        if ($eq -ge 0) { $t = $t.Substring($eq + 1) }
        $isDotPath = $t.StartsWith('./') -or $t.StartsWith('.\')
        if (-not ($isDotPath -or $script:PcgRepoCommandFileRegex.IsMatch($t))) { continue }
        $r = Resolve-PcgRepoRelPath -BaseRel $BaseRel -Path $t
        if (($null -ne $r) -and ($out -notcontains $r)) { $out += $r }
    }
    return , $out
}

function Invoke-PcgRepoAutoCommand {
    # An install-time command string: code patterns on the string itself
    # (inside the install-time path by definition) and the files it calls.
    param($Ctx, $Rec, [string]$Command, [int]$Line)
    $cmd = $Command
    if ($cmd.Length -gt $script:PcgRepoLineCap) { $cmd = $cmd.Substring(0, $script:PcgRepoLineCap) }
    $oneLine = $cmd.Replace("`r", ' ').Replace("`n", ' ')
    Find-PcgRepoCodeInText -Ctx $Ctx -Text $oneLine -Rel $Rec.Rel -InAuto $true -FixedLine $Line
    foreach ($f in (Get-PcgRepoCommandFiles -Command $Command -BaseRel $Rec.DirRel)) {
        Add-PcgRepoAutoFile -Ctx $Ctx -Rel $f
    }
}

function Get-PcgRepoKeyLine {
    # Internal: line of the first "<Key>" (JSON key) at or after From.
    param([string]$Text, [string]$Key, [int]$From = 0)
    if ($From -lt 0) { $From = 0 }
    $i = $Text.IndexOf('"' + $Key + '"', $From, [System.StringComparison]::Ordinal)
    if ($i -lt 0) {
        if ($From -gt 0) { return (Get-PcgRepoLineNumber -Text $Text -Index $From) }
        return 1
    }
    return (Get-PcgRepoLineNumber -Text $Text -Index $i)
}

function ConvertFrom-PcgRepoJsonText {
    # Internal: ConvertFrom-Json or $null on any parse problem.
    param([string]$Text)
    if ([string]::IsNullOrWhiteSpace($Text)) { return $null }
    try { return (ConvertFrom-Json -InputObject $Text) } catch { return $null }
}

function Invoke-PcgRepoAutoNpm {
    # R-AUTO-01: package.json lifecycle scripts that run on install.
    param($Ctx, $Rec, [string]$Text)
    $obj = ConvertFrom-PcgRepoJsonText -Text $Text
    if ($null -eq $obj) {
        Add-PcgRepoFileProblem -Ctx $Ctx -Key 'nc.manifest_parse' -Rel $Rec.Rel
        return
    }
    $scripts = Get-PcgField -Object $obj -Name 'scripts'
    if ($null -eq $scripts) { return }
    $from = $Text.IndexOf('"scripts"', [System.StringComparison]::Ordinal)
    foreach ($hook in $script:PcgRepoNpmHooks) {
        $cmd = Get-PcgField -Object $scripts -Name $hook
        if (-not ($cmd -is [string])) { continue }
        $line = Get-PcgRepoKeyLine -Text $Text -Key $hook -From $from
        Add-PcgRepoAutoRun -Ctx $Ctx -RuleId 'R-AUTO-01' -Ecosystem 'npm' -Rel $Rec.Rel -Line $line -Hook $hook -Summary $cmd -Evidence ($hook + ': ' + $cmd)
        Invoke-PcgRepoAutoCommand -Ctx $Ctx -Rec $Rec -Command $cmd -Line $line
    }
}

function Invoke-PcgRepoAutoComposer {
    # R-AUTO-04: composer.json install / update / autoload scripts and composer-plugin packages.
    param($Ctx, $Rec, [string]$Text)
    $obj = ConvertFrom-PcgRepoJsonText -Text $Text
    if ($null -eq $obj) {
        Add-PcgRepoFileProblem -Ctx $Ctx -Key 'nc.manifest_parse' -Rel $Rec.Rel
        return
    }
    $type = Get-PcgField -Object $obj -Name 'type'
    if (($type -is [string]) -and ($type -ceq 'composer-plugin')) {
        $line = Get-PcgRepoKeyLine -Text $Text -Key 'type'
        $ev = Get-PcgRepoText -Key 'ev.composer_plugin'
        Add-PcgRepoAutoRun -Ctx $Ctx -RuleId 'R-AUTO-04' -Ecosystem 'composer' -Rel $Rec.Rel -Line $line -Hook 'composer-plugin' -Summary $ev -Evidence $ev
    }
    $scripts = Get-PcgField -Object $obj -Name 'scripts'
    if ($null -eq $scripts) { return }
    $from = $Text.IndexOf('"scripts"', [System.StringComparison]::Ordinal)
    foreach ($hook in $script:PcgRepoComposerHooks) {
        $val = Get-PcgField -Object $scripts -Name $hook
        if ($null -eq $val) { continue }
        $cmds = @()
        foreach ($v in @($val)) { if ($v -is [string]) { $cmds += $v } }
        if ($cmds.Count -eq 0) { continue }
        $line = Get-PcgRepoKeyLine -Text $Text -Key $hook -From $from
        $joined = $cmds -join ' ; '
        Add-PcgRepoAutoRun -Ctx $Ctx -RuleId 'R-AUTO-04' -Ecosystem 'composer' -Rel $Rec.Rel -Line $line -Hook $hook -Summary $joined -Evidence ($hook + ': ' + $joined)
        foreach ($c in $cmds) { Invoke-PcgRepoAutoCommand -Ctx $Ctx -Rec $Rec -Command $c -Line $line }
    }
}

function Get-PcgRepoPyCodeLines {
    # Internal: setup.py lines with string literals and comments removed and
    # triple-quoted blocks skipped. Each item: @{ No; Code; Raw; TopLevel }.
    param([string]$Text)
    $out = New-Object 'System.Collections.Generic.List[object]'
    $inTriple = $null
    $no = 0
    foreach ($raw in $Text.Split([char]10)) {
        $no++
        $line = $raw
        if ($null -ne $inTriple) {
            $end = $line.IndexOf($inTriple)
            if ($end -lt 0) { continue }
            $line = (' ' * ($end + 3)) + $line.Substring($end + 3)
            $inTriple = $null
        }
        # Remove complete triple-quoted pieces on this line; remember an open one.
        $work = $line
        while ($true) {
            $a = $work.IndexOf('"""')
            $b = $work.IndexOf("'''")
            $q = $null
            $pos = -1
            if (($a -ge 0) -and (($b -lt 0) -or ($a -lt $b))) { $q = '"""'; $pos = $a } elseif ($b -ge 0) { $q = "'''"; $pos = $b }
            if ($null -eq $q) { break }
            $close = $work.IndexOf($q, $pos + 3)
            if ($close -lt 0) {
                $work = $work.Substring(0, $pos)
                $inTriple = $q
                break
            }
            $work = $work.Substring(0, $pos) + '""' + $work.Substring($close + 3)
        }
        $code = [regex]::Replace($work, '"(?:[^"\\]|\\.)*"|''(?:[^''\\]|\\.)*''', '""')
        $hash = $code.IndexOf('#')
        if ($hash -ge 0) { $code = $code.Substring(0, $hash) }
        if ($code.Trim().Length -eq 0) { continue }
        $top = -not ($raw.StartsWith(' ') -or $raw.StartsWith("`t"))
        $out.Add(@{ No = $no; Code = $code; Raw = $raw; TopLevel = $top })
    }
    return , $out
}

function Invoke-PcgRepoAutoSetupPy {
    # R-AUTO-02: cmdclass, or top-level code using process / network / decode
    # modules. setup.py itself is always an install-time file (R-CODE-08).
    param($Ctx, $Rec, [string]$Text)
    Add-PcgRepoAutoFile -Ctx $Ctx -Rel $Rec.Rel
    $lines = Get-PcgRepoPyCodeLines -Text $Text
    $cmd = $null
    $top = $null
    foreach ($l in $lines) {
        if (($null -eq $cmd) -and $script:PcgRepoCmdclassRegex.IsMatch($l.Code)) { $cmd = $l }
        if (($null -eq $top) -and $l.TopLevel -and $script:PcgRepoSetupRiskRegex.IsMatch($l.Code)) { $top = $l }
        if (($null -ne $cmd) -and ($null -ne $top)) { break }
    }
    if ($null -ne $cmd) {
        $ev = (Get-PcgRepoText -Key 'ev.setup_cmdclass') + ': ' + $cmd.Raw.Trim()
        Add-PcgRepoAutoRun -Ctx $Ctx -RuleId 'R-AUTO-02' -Ecosystem 'pypi' -Rel $Rec.Rel -Line $cmd.No -Hook 'cmdclass' -Summary $cmd.Raw -Evidence $ev
    }
    if ($null -ne $top) {
        $ev = Get-PcgRepoText -Key 'ev.setup_toplevel' -Args @($top.Raw.Trim())
        Add-PcgRepoAutoRun -Ctx $Ctx -RuleId 'R-AUTO-02' -Ecosystem 'pypi' -Rel $Rec.Rel -Line $top.No -Hook 'top-level code' -Summary $top.Raw -Evidence $ev
    }
}

function Invoke-PcgRepoAutoSetupCfg {
    # R-AUTO-03 for setup.cfg: only when it declares cmdclass.
    param($Ctx, $Rec, [string]$Text)
    $no = 0
    foreach ($raw in $Text.Split([char]10)) {
        $no++
        $t = $raw.Trim()
        if ($t.StartsWith('#') -or $t.StartsWith(';')) { continue }
        if ($script:PcgRepoCmdclassRegex.IsMatch($t)) {
            $ev = (Get-PcgRepoText -Key 'ev.setup_cfg_cmdclass') + ': ' + $t
            Add-PcgRepoAutoRun -Ctx $Ctx -RuleId 'R-AUTO-03' -Ecosystem 'pypi' -Rel $Rec.Rel -Line $no -Hook 'cmdclass' -Summary $t -Evidence $ev
            return
        }
    }
}

function Invoke-PcgRepoAutoPyproject {
    # R-AUTO-03: [build-system] build-backend outside the standard table, or
    # backend-path (a build backend inside the repository; its .py files are
    # install-time files).
    param($Ctx, $Rec, [string]$Text)
    $lines = $Text.Split([char]10)
    $inSection = $false
    $backend = $null
    $backendLine = 0
    $paths = @()
    $pathLine = 0
    $collecting = $false
    for ($i = 0; $i -lt $lines.Length; $i++) {
        $raw = $lines[$i]
        $t = $raw.Trim()
        if ($collecting) {
            foreach ($m in [regex]::Matches($t, '"([^"]*)"|''([^'']*)''')) { $paths += ($m.Groups[1].Value + $m.Groups[2].Value) }
            if ($t.IndexOf(']') -ge 0) { $collecting = $false }
            continue
        }
        if ($t.StartsWith('[')) {
            $inSection = ($t -match '^\[\s*build-system\s*\]')
            continue
        }
        if (-not $inSection) { continue }
        $m = [regex]::Match($t, '^build-backend\s*=\s*["'']([^"'']*)["'']')
        if ($m.Success) { $backend = $m.Groups[1].Value; $backendLine = $i + 1; continue }
        $m = [regex]::Match($t, '^backend-path\s*=\s*(.*)$')
        if ($m.Success) {
            $pathLine = $i + 1
            $rest = $m.Groups[1].Value
            $hashPos = $rest.IndexOf('#')
            foreach ($q in [regex]::Matches($rest, '"([^"]*)"|''([^'']*)''')) { $paths += ($q.Groups[1].Value + $q.Groups[2].Value) }
            if (($rest.IndexOf('[') -ge 0) -and ($rest.IndexOf(']') -lt 0) -and ($hashPos -lt 0 -or $hashPos -gt $rest.IndexOf('['))) { $collecting = $true }
        }
    }
    if (($null -ne $backend) -and ($script:PcgRepoStandardBackends -cnotcontains $backend.Trim())) {
        $ev = Get-PcgRepoText -Key 'ev.build_backend' -Args @($backend)
        Add-PcgRepoAutoRun -Ctx $Ctx -RuleId 'R-AUTO-03' -Ecosystem 'pypi' -Rel $Rec.Rel -Line $backendLine -Hook 'build-backend' -Summary $backend -Evidence $ev
    }
    if ($pathLine -gt 0) {
        $joined = $paths -join ', '
        $ev = Get-PcgRepoText -Key 'ev.backend_path' -Args @($joined)
        Add-PcgRepoAutoRun -Ctx $Ctx -RuleId 'R-AUTO-03' -Ecosystem 'pypi' -Rel $Rec.Rel -Line $pathLine -Hook 'backend-path' -Summary $joined -Evidence $ev
        $top = $null
        if ($null -ne $backend) { $top = (($backend.Split(':')[0]).Split('.')[0]).Trim() }
        foreach ($p in $paths) {
            $dirRel = Resolve-PcgRepoRelPath -BaseRel $Rec.DirRel -Path ($p + '/x')
            if ($null -eq $dirRel) { $dirRel = '' } else { $dirRel = Get-PcgRepoParentRel -Rel $dirRel }
            Add-PcgRepoBackendFiles -Ctx $Ctx -DirRel $dirRel -Top $top
        }
    }
}

function Add-PcgRepoBackendFiles {
    # Internal: .py files directly in DirRel, plus every .py file under
    # DirRel/<Top>/ (the backend package) and DirRel/<Top>.py.
    param($Ctx, [string]$DirRel, [AllowNull()][string]$Top)
    $pkgPrefix = $null
    if (-not [string]::IsNullOrEmpty($Top)) {
        $pkgPrefix = $Top + '/'
        if ($DirRel.Length -gt 0) { $pkgPrefix = $DirRel + '/' + $Top + '/' }
    }
    foreach ($rec in $Ctx.Files) {
        if (($rec.Ext -ne '.py') -or $rec.Hook) { continue }
        $direct = ($rec.DirRel -ceq $DirRel)
        $inPkg = ($null -ne $pkgPrefix) -and $rec.Rel.StartsWith($pkgPrefix, [System.StringComparison]::OrdinalIgnoreCase)
        if ($direct -or $inPkg) { Add-PcgRepoAutoFile -Ctx $Ctx -Rel $rec.Rel }
    }
}

function Invoke-PcgRepoAutoSource {
    # Dispatches one install-time source file (already read) by its kind.
    param($Ctx, $Rec, [string]$Kind, [string]$Text)
    switch ($Kind) {
        'npm'       { Invoke-PcgRepoAutoNpm -Ctx $Ctx -Rec $Rec -Text $Text }
        'setup.py'  { Invoke-PcgRepoAutoSetupPy -Ctx $Ctx -Rec $Rec -Text $Text }
        'pyproject' { Invoke-PcgRepoAutoPyproject -Ctx $Ctx -Rec $Rec -Text $Text }
        'setup.cfg' { Invoke-PcgRepoAutoSetupCfg -Ctx $Ctx -Rec $Rec -Text $Text }
        'composer'  { Invoke-PcgRepoAutoComposer -Ctx $Ctx -Rec $Rec -Text $Text }
    }
}

function Invoke-PcgRepoAutoByName {
    # Entry points recognised from the name alone: git hooks that are not
    # samples (R-AUTO-05) and install helper scripts at the repository root
    # or directly in scripts/ (R-AUTO-06). Both become install-time files.
    param($Ctx, $Rec)
    if ($Rec.Hook) {
        if ($Rec.LName.EndsWith('.sample')) { return }
        $ev = Get-PcgRepoText -Key 'ev.git_hook' -Args @($Rec.Name)
        Add-PcgRepoAutoRun -Ctx $Ctx -RuleId 'R-AUTO-05' -Ecosystem 'git' -Rel $Rec.Rel -Line 1 -Hook $Rec.Name -Summary $ev -Evidence $ev
        Add-PcgRepoAutoFile -Ctx $Ctx -Rel $Rec.Rel
        return
    }
    $atRoot = ($Rec.DirRel.Length -eq 0) -or ($Rec.DirRel -ieq 'scripts')
    if (-not $atRoot) { return }
    if (($script:PcgRepoInstallScriptExts -ccontains $Rec.Ext) -or ($Rec.LName -eq 'makefile')) {
        $ev = Get-PcgRepoText -Key 'ev.install_script' -Args @($Rec.Rel)
        Add-PcgRepoAutoRun -Ctx $Ctx -RuleId 'R-AUTO-06' -Ecosystem 'script' -Rel $Rec.Rel -Line 1 -Hook 'install-script' -Summary $ev -Evidence $ev
        Add-PcgRepoAutoFile -Ctx $Ctx -Rel $Rec.Rel
    }
}
