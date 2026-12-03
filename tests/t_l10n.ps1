. "$PSScriptRoot\lib\testlib.ps1"
. "$PSScriptRoot\samples\hook\hookharness.ps1"

# t_l10n.ps1 - L10N-01 / L10N-02 (03-features 5.6): two-language texts.
#   (a) ko and en key sets are the same in every message file, hook message file and rule file,
#       with the same {placeholder} sets, and no empty text.
#   (b) lang=en: check-file, check-link, check-repo, check-package, usage errors and hook blocks print
#       no Hangul at all and carry the English text.
#   (c) lang=ko: the same cases print Korean text.
#   (d) language decision order: config.json lang, then <plugin root>\pcguard.defaults.json, then ko.
#       Checked on a copy of the plugin under the test folder (the real root never gets a defaults file).
#   (e) PCGUARD_TEST_LANG ("ko" or "en", tests only) wins over config.json and the defaults file; any other
#       value (fr, EN, empty) is ignored. This test decides the language itself: it removes the variable from
#       its own environment (tests\run.ps1 sets it to ko for the other test files), so every child process
#       starts without it, and the (e) cases add it explicitly.
# Paths are all relative to $PSScriptRoot, so this file also runs in the public edition.
# Failure messages never echo stdout/stderr text. Windows PowerShell 5.1, pure ASCII.

$ErrorActionPreference = 'Stop'

# This test chooses the language itself: no PCGUARD_TEST_LANG from the runner reaches any child process.
Remove-Item -LiteralPath 'Env:PCGUARD_TEST_LANG' -ErrorAction SilentlyContinue

$Root = Split-Path -Parent $PSScriptRoot
$EngineDir = Join-Path $Root 'engine'
$RulesDir = Join-Path $Root 'rules'
$HooksDir = Join-Path $Root 'hooks'
$PsExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$MachinePath = [Environment]::GetEnvironmentVariable('PSModulePath', 'Machine')
$Utf8 = New-Object System.Text.UTF8Encoding($false)
$Utf8Strict = New-Object System.Text.UTF8Encoding($false, $true)

$TmpBase = $env:PCGUARD_TEST_TMP
if ([string]::IsNullOrEmpty($TmpBase)) { $TmpBase = Join-Path $env:TEMP ('pcguard-test-' + [Guid]::NewGuid().ToString('N').Substring(0, 8)) }
$TestRoot = Join-Path $TmpBase 'l10n'
New-Item -ItemType Directory -Force -Path $TestRoot | Out-Null
$global:L10nCaseNo = 0

# ---------------------------------------------------------------- helpers

function Read-L10nJson {
    param([string]$Path)
    $bytes = [System.IO.File]::ReadAllBytes($Path)
    $start = 0
    if (($bytes.Length -ge 3) -and ($bytes[0] -eq 0xEF) -and ($bytes[1] -eq 0xBB) -and ($bytes[2] -eq 0xBF)) { $start = 3 }
    $text = $Utf8Strict.GetString($bytes, $start, $bytes.Length - $start)
    return (ConvertFrom-Json -InputObject $text)
}

function Get-RelPath {
    param([string]$Full)
    return $Full.Substring($Root.Length).TrimStart('\')
}

# Built from code points so this file stays pure ASCII.
$script:HangulPattern = '[' + [char]0xAC00 + '-' + [char]0xD7A3 + [char]0x1100 + '-' + [char]0x11FF + [char]0x3130 + '-' + [char]0x318F + ']'

function Test-Hangul {
    # Hangul syllables, Hangul Jamo, Hangul compatibility Jamo.
    param([string]$Text)
    if ([string]::IsNullOrEmpty($Text)) { return $false }
    return [regex]::IsMatch($Text, $script:HangulPattern)
}

function Get-PropNames {
    param($Obj)
    if ($null -eq $Obj) { return @() }
    return @($Obj.PSObject.Properties | ForEach-Object { $_.Name })
}

function Get-Placeholders {
    param([string]$Text)
    return @([regex]::Matches($Text, '\{[A-Za-z0-9_.]+\}') | ForEach-Object { $_.Value } | Sort-Object -Unique)
}

function Compare-LangSets {
    # Compares two objects (name -> text). Returns the list of problems (key names only, never text).
    param($Ko, $En, [string[]]$Skip = @())
    $problems = @()
    $koNames = @(Get-PropNames $Ko | Where-Object { $Skip -cnotcontains $_ })
    $enNames = @(Get-PropNames $En | Where-Object { $Skip -cnotcontains $_ })
    foreach ($k in $koNames) { if ($enNames -cnotcontains $k) { $problems += ('en lacks key ' + $k) } }
    foreach ($k in $enNames) { if ($koNames -cnotcontains $k) { $problems += ('ko lacks key ' + $k) } }
    foreach ($k in $koNames) {
        if ($enNames -cnotcontains $k) { continue }
        $a = $Ko.PSObject.Properties[$k].Value
        $b = $En.PSObject.Properties[$k].Value
        if (($a -isnot [string]) -or ($a.Length -eq 0)) { $problems += ('ko text is empty or not a string: ' + $k); continue }
        if (($b -isnot [string]) -or ($b.Length -eq 0)) { $problems += ('en text is empty or not a string: ' + $k); continue }
        $pa = (Get-Placeholders $a) -join '|'
        $pb = (Get-Placeholders $b) -join '|'
        if ($pa -cne $pb) { $problems += ('placeholders differ: ' + $k) }
    }
    return , $problems
}

function Assert-NoProblems {
    param($Problems, [string]$What)
    $arr = @($Problems)
    if ($arr.Count -gt 0) {
        $shown = @($arr | Select-Object -First 15)
        throw ($What + ' (' + $arr.Count + '): ' + ($shown -join '; '))
    }
}

function New-L10nFolder {
    param([string]$Name)
    $global:L10nCaseNo++
    $p = Join-Path $TestRoot ('{0:D3}-{1}' -f $global:L10nCaseNo, $Name)
    New-Item -ItemType Directory -Force -Path $p | Out-Null
    return $p
}

function New-L10nHome {
    # A fresh state folder. -Lang writes config.json with that lang; -ConfigText writes the text as it is.
    param([string]$Lang = '', [string]$ConfigText = '')
    $h = New-L10nFolder 'home'
    if ($ConfigText.Length -gt 0) {
        [System.IO.File]::WriteAllText((Join-Path $h 'config.json'), $ConfigText, $Utf8)
    } elseif ($Lang.Length -gt 0) {
        [System.IO.File]::WriteAllText((Join-Path $h 'config.json'), ('{"schema_version":"1","lang":"' + $Lang + '"}'), $Utf8)
    }
    return $h
}

function Write-L10nText {
    param([string]$Base, [string]$Rel, [string]$Text)
    $full = Join-Path $Base ($Rel -replace '/', '\')
    $dir = Split-Path -Parent $full
    if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
    [System.IO.File]::WriteAllText($full, $Text, $Utf8)
    return $full
}

function Invoke-L10nEngine {
    # Runs <PluginRoot>\engine\<Script> in a child powershell.exe. Returns @{ Code; Out; Err } (UTF-8 decoded).
    param([string]$Script, [string]$ArgText, [string]$HomeDir, [string]$PluginRoot = $Root, [int]$TimeoutSec = 120, [hashtable]$Env = @{})
    $scriptPath = Join-Path (Join-Path $PluginRoot 'engine') $Script
    if (-not (Test-Path -LiteralPath $scriptPath -PathType Leaf)) { throw ('missing ' + $Script) }
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $PsExe
    $line = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + $scriptPath + '"'
    if (-not [string]::IsNullOrEmpty($ArgText)) { $line += ' ' + $ArgText }
    $psi.Arguments = $line
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.EnvironmentVariables['PSModulePath'] = $MachinePath
    $psi.EnvironmentVariables['PCGUARD_HOME'] = $HomeDir
    foreach ($k in $Env.Keys) { $psi.EnvironmentVariables[[string]$k] = [string]$Env[$k] }
    $proc = [System.Diagnostics.Process]::Start($psi)
    $proc.StandardInput.Close()
    $outMs = New-Object System.IO.MemoryStream
    $errMs = New-Object System.IO.MemoryStream
    $t1 = $proc.StandardOutput.BaseStream.CopyToAsync($outMs)
    $t2 = $proc.StandardError.BaseStream.CopyToAsync($errMs)
    if (-not $proc.WaitForExit($TimeoutSec * 1000)) {
        try { $proc.Kill() } catch { }
        throw ($Script + ' did not finish within ' + $TimeoutSec + ' seconds')
    }
    [void]$t1.Wait(10000)
    [void]$t2.Wait(10000)
    return @{ Code = $proc.ExitCode; Out = $Utf8.GetString($outMs.ToArray()); Err = $Utf8.GetString($errMs.ToArray()) }
}

function Get-L10nJsonOut {
    param($R, [string]$What)
    Assert-Equal 0 $R.Code ($What + ': exit code')
    Assert-True ($R.Out.Trim().Length -gt 0) ($What + ': stdout is empty')
    try { return (ConvertFrom-Json -InputObject $R.Out) } catch { throw ($What + ': stdout is not JSON') }
}

function Get-L10nFinding {
    param($J, [string]$RuleId, [string]$What)
    $f = @(@($J.findings) | Where-Object { $_.rule_id -ceq $RuleId })
    Assert-True ($f.Count -ge 1) ($What + ': finding ' + $RuleId + ' is missing')
    return $f[0]
}

function Get-RuleField {
    # The { ko, en } object of a rule field ('title' or 'why') from a rule file.
    param($RuleFile, [string]$RuleId, [string]$Field)
    $r = @(@($RuleFile.rules) | Where-Object { $_.rule_id -ceq $RuleId })
    if ($r.Count -lt 1) { throw ('rule not found in the rule file: ' + $RuleId) }
    return $r[0].$Field
}

$FileRules = Read-L10nJson (Join-Path $RulesDir 'file-rules.json')
$LinkRules = Read-L10nJson (Join-Path $RulesDir 'link-rules.json')
$RepoRules = Read-L10nJson (Join-Path $RulesDir 'repo-rules.json')
$HookKo = Read-L10nJson (Join-Path $HooksDir 'messages.json')
$HookEn = Read-L10nJson (Join-Path $HooksDir 'messages-en.json')

# ---------------------------------------------------------------- (a) key sets

$msgFiles = @(Get-ChildItem -LiteralPath $EngineDir -Recurse -File -Filter 'messages*.json' | Sort-Object FullName)

Invoke-Case 'L10N-02 keys: at least one engine message file of each kind exists' {
    $names = @($msgFiles | ForEach-Object { Get-RelPath $_.FullName })
    $pairs = @($msgFiles | Where-Object { $_.Name -ceq 'messages-ko.json' })
    $inOne = @($msgFiles | Where-Object { ($_.Name -cne 'messages-ko.json') -and ($_.Name -cne 'messages-en.json') })
    Assert-True ($pairs.Count -ge 3) 'messages-ko.json / messages-en.json pairs (common, file, link)'
    Assert-True ($inOne.Count -ge 1) 'ko+en-in-one message files (engine\repo)'
    Assert-True ($names.Count -ge 5) 'at least five engine message files'
}

foreach ($mf in $msgFiles) {
    $rel = Get-RelPath $mf.FullName
    if ($mf.Name -ceq 'messages-en.json') {
        $kop = Join-Path $mf.DirectoryName 'messages-ko.json'
        Invoke-Case ('L10N-02 keys: ' + $rel + ' has its messages-ko.json partner') {
            Assert-True (Test-Path -LiteralPath $kop -PathType Leaf) 'messages-ko.json is missing next to messages-en.json'
        }
        continue
    }
    if ($mf.Name -ceq 'messages-ko.json') {
        $enp = Join-Path $mf.DirectoryName 'messages-en.json'
        $kofile = $mf.FullName
        Invoke-Case ('L10N-02 keys: ' + $rel + ' <-> messages-en.json') {
            Assert-True (Test-Path -LiteralPath $enp -PathType Leaf) 'messages-en.json is missing next to messages-ko.json'
            $ko = (Read-L10nJson $kofile).messages
            $en = (Read-L10nJson $enp).messages
            Assert-True (($null -ne $ko) -and ($null -ne $en)) 'both files need a "messages" object'
            Assert-NoProblems (Compare-LangSets $ko $en) 'key or text problems'
        }
        continue
    }
    $onefile = $mf.FullName
    Invoke-Case ('L10N-02 keys: ' + $rel + ' ko <-> en') {
        $m = (Read-L10nJson $onefile).messages
        Assert-True ($null -ne $m) 'a "messages" object is needed'
        Assert-True (($null -ne $m.ko) -and ($null -ne $m.en)) 'both ko and en are needed'
        Assert-NoProblems (Compare-LangSets $m.ko $m.en) 'key or text problems'
    }
}

Invoke-Case 'L10N-02 keys: hooks\messages.json <-> hooks\messages-en.json (schema_version aside)' {
    Assert-NoProblems (Compare-LangSets $HookKo $HookEn @('schema_version')) 'key or text problems'
    Assert-True ((Test-Hangul ([string]$HookKo.block_prefix))) 'messages.json holds Korean'
    foreach ($n in (Get-PropNames $HookEn)) {
        if ($n -ceq 'schema_version') { continue }
        Assert-True (-not (Test-Hangul ([string]$HookEn.$n))) ('messages-en.json key ' + $n + ' holds Hangul')
    }
}

foreach ($rf in @(Get-ChildItem -LiteralPath $RulesDir -File -Filter '*.json' | Sort-Object Name)) {
    $rrel = Get-RelPath $rf.FullName
    $rpath = $rf.FullName
    Invoke-Case ('L10N-02 keys: ' + $rrel + ' every rule has title and why as { ko, en }') {
        $o = Read-L10nJson $rpath
        Assert-True ($null -ne $o.rules) 'a "rules" array is needed'
        $problems = @()
        $count = 0
        foreach ($r in @($o.rules)) {
            $count++
            $id = [string]$r.rule_id
            foreach ($field in @('title', 'why')) {
                $v = $r.$field
                if (($null -eq $v) -or ($v -is [string])) { $problems += ($id + ' ' + $field + ' is not a { ko, en } object'); continue }
                foreach ($l in @('ko', 'en')) {
                    $t = $v.$l
                    if (($t -isnot [string]) -or ([string]::IsNullOrWhiteSpace($t))) { $problems += ($id + ' ' + $field + '.' + $l + ' is empty') }
                }
                if (($v.en -is [string]) -and (Test-Hangul $v.en)) { $problems += ($id + ' ' + $field + '.en holds Hangul') }
                if (($v.ko -is [string]) -and ($v.en -is [string]) -and ((((Get-Placeholders $v.ko) -join '|')) -cne (((Get-Placeholders $v.en) -join '|')))) { $problems += ($id + ' ' + $field + ' placeholders differ') }
            }
            foreach ($lm in @($r.learn_more)) {
                if (($null -ne $lm) -and ($null -ne $lm.label) -and ($lm.label -isnot [string])) {
                    foreach ($l in @('ko', 'en')) {
                        $t = $lm.label.$l
                        if (($t -isnot [string]) -or ([string]::IsNullOrWhiteSpace($t))) { $problems += ($id + ' learn_more label.' + $l + ' is empty') }
                    }
                }
            }
        }
        Assert-True ($count -ge 1) 'the rule file has no rules'
        Assert-NoProblems $problems 'rule text problems'
    }
}

# ---------------------------------------------------------------- samples for (b) and (c)

$SampleDir = New-L10nFolder 'samples'
$PlainTxt = Write-L10nText $SampleDir 'plain/notes.txt' ('just a short note' + "`r`n")
$DoubleExt = Write-L10nText $SampleDir 'dbl/memo.pdf.exe' ('plain text, not a program' + "`r`n")
$RiskyRepo = Join-Path $SampleDir 'risky-repo'
[void](Write-L10nText $RiskyRepo 'package.json' ('{"name":"pcg-l10n-demo","version":"1.0.0","scripts":{"postinstall":"node scripts/post.js"}}' + "`n"))
[void](Write-L10nText $RiskyRepo 'scripts/post.js' ('console.log("demo");' + "`n"))
$EnvRepo = New-TestRepo 'l10n-env' @{ '.env' = 'x'; 'README.md' = 'hello' } -Stage
$CleanRepo = New-TestRepo 'l10n-clean' @{ 'README.md' = 'hello' } -Stage

function Invoke-L10nHook {
    param([string]$Command, [string]$Cwd, [string]$HomeDir, [hashtable]$Env = @{}, [string]$PluginRoot = '')
    if ([string]::IsNullOrEmpty($PluginRoot)) { $PluginRoot = $Root }
    $json = New-HookJson -Command $Command -Cwd $Cwd -Session 'sess-l10n'
    return (Invoke-Guard -InputText $json -HomeDir $HomeDir -Env $Env -PluginRoot $PluginRoot)
}

function Get-HookText {
    param($R)
    return ((Get-Reason $R) + "`n" + (Get-SysMsg $R) + "`n" + $R.Stderr)
}

# ---------------------------------------------------------------- (b) lang=en, (c) lang=ko

foreach ($lang in @('en', 'ko')) {
    $L = $lang
    $isEn = ($L -ceq 'en')

    Invoke-Case ('L10N-02 ' + $L + ': check-file plain txt') {
        $h = New-L10nHome $L
        $r = Invoke-L10nEngine 'check-file.ps1' ('-Path "' + $PlainTxt + '"') $h
        $j = Get-L10nJsonOut $r 'check-file'
        $f = Get-L10nFinding $j 'F-HASH-01' 'check-file'
        $want = [string](Get-RuleField $FileRules 'F-HASH-01' 'title').$L
        Assert-Equal $want ([string]$f.title) 'finding title is in the chosen language'
        Assert-Equal ([string](Get-RuleField $FileRules 'F-HASH-01' 'why').$L) ([string]$f.why) 'finding why is in the chosen language'
        $all = $r.Out + $r.Err
        if ($isEn) { Assert-True (-not (Test-Hangul $all)) 'output holds Hangul under lang=en' }
        else { Assert-True (Test-Hangul $all) 'no Korean text under lang=ko' }
    }

    Invoke-Case ('L10N-02 ' + $L + ': check-file double extension (finding with evidence)') {
        $h = New-L10nHome $L
        $r = Invoke-L10nEngine 'check-file.ps1' ('-Path "' + $DoubleExt + '"') $h
        $j = Get-L10nJsonOut $r 'check-file'
        $f = Get-L10nFinding $j 'F-EXT-01' 'check-file'
        Assert-Equal ([string](Get-RuleField $FileRules 'F-EXT-01' 'title').$L) ([string]$f.title) 'title'
        Assert-Equal ([string](Get-RuleField $FileRules 'F-EXT-01' 'why').$L) ([string]$f.why) 'why'
        $all = $r.Out + $r.Err
        if ($isEn) { Assert-True (-not (Test-Hangul $all)) 'output holds Hangul under lang=en (evidence, notices, labels)' }
        else { Assert-True (Test-Hangul ([string]$f.evidence)) 'evidence is not Korean under lang=ko' }
    }

    Invoke-Case ('L10N-02 ' + $L + ': check-link example.com (no finding needed) and a finding link') {
        $h = New-L10nHome $L
        $r1 = Invoke-L10nEngine 'check-link.ps1' '-Url "https://example.com/"' $h
        $j1 = Get-L10nJsonOut $r1 'check-link example.com'
        if ($isEn) { Assert-True (-not (Test-Hangul ($r1.Out + $r1.Err))) 'example.com output holds Hangul under lang=en' }
        $r2 = Invoke-L10nEngine 'check-link.ps1' ('-Url "http://example.com' + [string][char]64 + 'outside.example/login"') $h
        $j2 = Get-L10nJsonOut $r2 'check-link userinfo'
        $f = Get-L10nFinding $j2 'L-USR-01' 'check-link'
        Assert-Equal ([string](Get-RuleField $LinkRules 'L-USR-01' 'title').$L) ([string]$f.title) 'title'
        Assert-Equal ([string](Get-RuleField $LinkRules 'L-USR-01' 'why').$L) ([string]$f.why) 'why'
        if ($isEn) { Assert-True (-not (Test-Hangul ($r2.Out + $r2.Err))) 'link output holds Hangul under lang=en' }
        else { Assert-True (Test-Hangul ([string]$f.evidence)) 'evidence is not Korean under lang=ko' }
    }

    Invoke-Case ('L10N-02 ' + $L + ': check-repo with an auto-run finding') {
        $h = New-L10nHome $L
        $r = Invoke-L10nEngine 'check-repo.ps1' ('-Path "' + $RiskyRepo + '"') $h
        $j = Get-L10nJsonOut $r 'check-repo'
        $f = Get-L10nFinding $j 'R-AUTO-01' 'check-repo'
        Assert-Equal ([string](Get-RuleField $RepoRules 'R-AUTO-01' 'title').$L) ([string]$f.title) 'title'
        Assert-Equal ([string](Get-RuleField $RepoRules 'R-AUTO-01' 'why').$L) ([string]$f.why) 'why'
        $all = $r.Out + $r.Err
        if ($isEn) { Assert-True (-not (Test-Hangul $all)) 'output holds Hangul under lang=en' }
        else { Assert-True (Test-Hangul ([string]$f.title)) 'title is not Korean under lang=ko' }
    }

    Invoke-Case ('L10N-02 ' + $L + ': check-package with a look-alike name') {
        $h = New-L10nHome $L
        $r = Invoke-L10nEngine 'check-package.ps1' '-Ecosystem npm -Name "lodahs"' $h
        $j = Get-L10nJsonOut $r 'check-package'
        $f = Get-L10nFinding $j 'R-DEP-02' 'check-package'
        Assert-Equal ([string](Get-RuleField $RepoRules 'R-DEP-02' 'title').$L) ([string]$f.title) 'title'
        Assert-Equal ([string](Get-RuleField $RepoRules 'R-DEP-02' 'why').$L) ([string]$f.why) 'why'
        $all = $r.Out + $r.Err
        if ($isEn) { Assert-True (-not (Test-Hangul $all)) 'output holds Hangul under lang=en (evidence, notes)' }
        else { Assert-True (Test-Hangul ([string]$f.evidence)) 'evidence is not Korean under lang=ko' }
    }

    Invoke-Case ('L10N-02 ' + $L + ': usage errors (no arguments) -> exit 1, one stderr line, empty stdout') {
        $h = New-L10nHome $L
        foreach ($s in @('check-file.ps1', 'check-link.ps1', 'check-repo.ps1', 'check-package.ps1')) {
            $r = Invoke-L10nEngine $s '' $h
            Assert-Equal 1 $r.Code ($s + ': exit code')
            Assert-Equal '' $r.Out.Trim() ($s + ': stdout must be empty')
            $err = $r.Err.Trim()
            Assert-True ($err.Length -gt 0) ($s + ': stderr is empty')
            Assert-True ($err.IndexOf("`n") -lt 0) ($s + ': stderr is more than one line')
            if ($isEn) { Assert-True (-not (Test-Hangul $err)) ($s + ': usage error holds Hangul under lang=en') }
            else { Assert-True (Test-Hangul $err) ($s + ': usage error is not Korean under lang=ko') }
        }
    }

    Invoke-Case ('L10N-02 ' + $L + ': hook block texts (H1 deny, self-test marker, HX-01 error, warn mode)') {
        $pfxWant = [string]$HookKo.block_prefix
        $pfxOther = [string]$HookEn.block_prefix
        if ($isEn) { $pfxWant = [string]$HookEn.block_prefix; $pfxOther = [string]$HookKo.block_prefix }

        $h1 = New-L10nHome $L
        $r1 = Invoke-L10nHook 'git commit -m x' $EnvRepo $h1
        Assert-Equal 'deny' (Get-Decision $r1) 'H1 decision'
        $t1 = Get-HookText $r1
        Assert-True ($t1.Contains($pfxWant)) 'H1 reason lacks the block prefix of the chosen language'
        Assert-True (-not $t1.Contains($pfxOther)) 'H1 reason holds the other language prefix'
        Assert-True ($t1.Contains('/plugin disable pcguard-oss')) 'H1 reason lacks the escape hatch'

        $stWant = [string]$HookKo.selftest
        if ($isEn) { $stWant = [string]$HookEn.selftest }
        $h2 = New-L10nHome $L
        $r2 = Invoke-L10nHook 'echo PCGUARD-SELFTEST' $CleanRepo $h2
        Assert-Equal 'deny' (Get-Decision $r2) 'self-test decision'
        Assert-Equal ($pfxWant + ' ' + $stWant) (Get-Reason $r2) 'self-test reason is the chosen language text'
        if ($isEn) { Assert-True (-not (Test-Hangul (Get-HookText $r2))) 'self-test reason holds Hangul under lang=en' }

        # HX-01: an injected fault on a git commit -> fatal_deny (config is read before the fault, so lang applies)
        $fatalWant = [string]$HookKo.fatal_deny
        if ($isEn) { $fatalWant = [string]$HookEn.fatal_deny }
        $h3 = New-L10nHome $L
        $r3 = Invoke-L10nHook 'git commit -m x' $CleanRepo $h3 @{ PCGUARD_TEST_FAULT = 'throw' }
        Assert-Equal 'deny' (Get-Decision $r3) 'HX-01 decision'
        $t3 = Get-HookText $r3
        Assert-True ($t3.Contains($pfxWant)) 'HX-01 reason lacks the block prefix of the chosen language'
        Assert-True ($t3.Contains($fatalWant)) 'HX-01 reason lacks the fatal_deny text of the chosen language'
        if ($isEn) { Assert-True (-not (Test-Hangul $t3)) 'HX-01 reason holds Hangul under lang=en' }

        # warn mode: the message goes out as systemMessage
        $warnWant = [string]$HookKo.warn_prefix
        if ($isEn) { $warnWant = [string]$HookEn.warn_prefix }
        $h4 = New-L10nHome '' ('{"schema_version":"1","lang":"' + $L + '","commit_guard":"warn"}')
        $r4 = Invoke-L10nHook 'git commit -m x' $EnvRepo $h4
        $t4 = Get-HookText $r4
        Assert-True ($t4.Contains($warnWant)) 'warn text lacks the warn prefix of the chosen language'
        if ($isEn) { Assert-True (-not (Test-Hangul $t4)) 'warn text holds Hangul under lang=en' }

        # off reminder (once per session)
        $remWant = ([string]$HookKo.off_reminder).Substring(0, 6)
        if ($isEn) { $remWant = ([string]$HookEn.off_reminder).Substring(0, 9) }
        $h5 = New-L10nHome '' ('{"schema_version":"1","lang":"' + $L + '","egress_guard":"off"}')
        $r5 = Invoke-L10nHook 'echo hello' $CleanRepo $h5
        $t5 = Get-HookText $r5
        Assert-True ($t5.Contains($remWant)) 'off reminder text is not in the chosen language'
        if ($isEn) { Assert-True (-not (Test-Hangul $t5)) 'off reminder holds Hangul under lang=en' }
    }
}

# ---------------------------------------------------------------- (d) language decision order

# A copy of the plugin (hooks, engine, rules, plugin.json) under the test folder, so a defaults file can be
# placed at the plugin root without touching the real root.
function New-L10nPluginCopy {
    param([string]$DefaultsText = '')
    $dst = New-L10nFolder 'plugin'
    foreach ($d in @('hooks', 'engine', 'rules')) {
        Copy-Item -LiteralPath (Join-Path $Root $d) -Destination (Join-Path $dst $d) -Recurse -Force
    }
    [void][System.IO.Directory]::CreateDirectory((Join-Path $dst '.claude-plugin'))
    Copy-Item -LiteralPath (Join-Path $Root '.claude-plugin\plugin.json') -Destination (Join-Path $dst '.claude-plugin\plugin.json') -Force
    if ($DefaultsText.Length -gt 0) { [System.IO.File]::WriteAllText((Join-Path $dst 'pcguard.defaults.json'), $DefaultsText, $Utf8) }
    return $dst
}

function Get-HookLang {
    # 'ko' or 'en' by the block prefix of a self-test block run against the given plugin copy and home.
    param([string]$PluginRoot, [string]$HomeDir, [hashtable]$Env = @{})
    $r = Invoke-L10nHook 'echo PCGUARD-SELFTEST' $CleanRepo $HomeDir $Env $PluginRoot
    Assert-Equal 'deny' (Get-Decision $r) 'self-test decision'
    $reason = Get-Reason $r
    if ($reason.StartsWith([string]$HookEn.block_prefix, [StringComparison]::Ordinal)) { return 'en' }
    if ($reason.StartsWith([string]$HookKo.block_prefix, [StringComparison]::Ordinal)) { return 'ko' }
    throw 'self-test reason starts with neither language prefix'
}

function Get-EngineLang {
    # 'ko' or 'en' by the finding title of check-package run against the given plugin copy and home.
    param([string]$PluginRoot, [string]$HomeDir, [hashtable]$Env = @{})
    $r = Invoke-L10nEngine 'check-package.ps1' '-Ecosystem npm -Name "lodahs"' $HomeDir $PluginRoot 120 $Env
    $j = Get-L10nJsonOut $r 'check-package (plugin copy)'
    $f = Get-L10nFinding $j 'R-DEP-02' 'check-package (plugin copy)'
    $title = [string]$f.title
    $t = Get-RuleField $RepoRules 'R-DEP-02' 'title'
    if ($title -ceq [string]$t.en) { return 'en' }
    if ($title -ceq [string]$t.ko) { return 'ko' }
    throw 'finding title matches neither language'
}

$DefEn = '{"schema_version":"1","lang":"en"}'

Invoke-Case 'L10N-02 order: no lang in config and no pcguard.defaults.json at the plugin root -> ko (hook and engine)' {
    $plug = New-L10nPluginCopy
    Assert-True (-not (Test-Path -LiteralPath (Join-Path $plug 'pcguard.defaults.json'))) 'the copy must have no defaults file'
    foreach ($cfg in @('', '{"schema_version":"1"}', '{"schema_version":"1","lang":"fr"}', '{"schema_version":"1","lang":"EN"}', '{ broken json')) {
        $h = New-L10nHome '' $cfg
        Assert-Equal 'ko' (Get-HookLang $plug $h) ('hook language for config [' + $cfg + ']')
    }
    Assert-Equal 'ko' (Get-EngineLang $plug (New-L10nHome)) 'engine language with an empty home'
    Assert-Equal 'ko' (Get-EngineLang $plug (New-L10nHome '' '{"schema_version":"1","lang":"fr"}')) 'engine language with an invalid lang'
}

Invoke-Case 'L10N-02 order: pcguard.defaults.json {"lang":"en"} at the plugin root -> en when config has no valid lang' {
    $plug = New-L10nPluginCopy $DefEn
    foreach ($cfg in @('', '{"schema_version":"1"}', '{"schema_version":"1","lang":"fr"}', '{"schema_version":"1","lang":"EN"}', '{ broken json (HX-01 path)')) {
        $h = New-L10nHome '' $cfg
        Assert-Equal 'en' (Get-HookLang $plug $h) ('hook language for config [' + $cfg + ']')
    }
    Assert-Equal 'en' (Get-EngineLang $plug (New-L10nHome)) 'engine language with an empty home'
    Assert-Equal 'en' (Get-EngineLang $plug (New-L10nHome '' '{ broken json')) 'engine language with a broken config'
}

Invoke-Case 'L10N-02 order: config lang wins over pcguard.defaults.json (both directions)' {
    $plugEn = New-L10nPluginCopy $DefEn
    $plugKo = New-L10nPluginCopy '{"schema_version":"1","lang":"ko"}'
    Assert-Equal 'ko' (Get-HookLang $plugEn (New-L10nHome 'ko')) 'hook: config ko beats defaults en'
    Assert-Equal 'ko' (Get-EngineLang $plugEn (New-L10nHome 'ko')) 'engine: config ko beats defaults en'
    Assert-Equal 'en' (Get-HookLang $plugKo (New-L10nHome 'en')) 'hook: config en beats defaults ko'
    Assert-Equal 'en' (Get-EngineLang $plugKo (New-L10nHome 'en')) 'engine: config en beats defaults ko'
}

Invoke-Case 'L10N-02 order: a broken or invalid pcguard.defaults.json is skipped -> ko' {
    foreach ($def in @('{ not json', '{"lang":"fr"}', '{"lang":"EN"}', '[1,2]')) {
        $plug = New-L10nPluginCopy $def
        Assert-Equal 'ko' (Get-HookLang $plug (New-L10nHome)) ('hook language for defaults [' + $def + ']')
    }
}

Invoke-Case 'L10N-02 hook: a message file without a key does not borrow the other language (English ASCII fallback only)' {
    $plug = New-L10nPluginCopy $DefEn
    $mp = Join-Path $plug 'hooks\messages-en.json'
    [System.IO.File]::WriteAllText($mp, '{"schema_version":"1","block_prefix":"[pcguard-oss] test prefix."}', $Utf8)
    $r = Invoke-L10nHook 'echo PCGUARD-SELFTEST' $CleanRepo (New-L10nHome) @{} $plug
    Assert-Equal 'deny' (Get-Decision $r) 'decision'
    $reason = Get-Reason $r
    Assert-True ($reason.StartsWith('[pcguard-oss] test prefix.')) 'the key that exists is used'
    Assert-True (-not (Test-Hangul $reason)) 'a missing key must not be filled from the Korean file'
    Assert-True ($reason.Contains('SELFTEST')) 'the built-in English text for the missing key is used'
}

# ---------------------------------------------------------------- (e) PCGUARD_TEST_LANG

function Get-LinkLang {
    # 'ko' or 'en' by the finding title of check-link (userinfo link) run against the given plugin copy and home.
    param([string]$PluginRoot, [string]$HomeDir, [hashtable]$Env = @{})
    $url = 'http://example.com' + [string][char]64 + 'outside.example/login'
    $r = Invoke-L10nEngine 'check-link.ps1' ('-Url "' + $url + '"') $HomeDir $PluginRoot 120 $Env
    $j = Get-L10nJsonOut $r 'check-link (plugin copy)'
    $f = Get-L10nFinding $j 'L-USR-01' 'check-link (plugin copy)'
    $title = [string]$f.title
    $t = Get-RuleField $LinkRules 'L-USR-01' 'title'
    if ($title -ceq [string]$t.en) { return 'en' }
    if ($title -ceq [string]$t.ko) { return 'ko' }
    throw 'link finding title matches neither language'
}

Invoke-Case 'L10N-02 test lang (i): config en + PCGUARD_TEST_LANG=ko -> ko (hook, check-link, check-package)' {
    $plug = New-L10nPluginCopy
    $e = @{ PCGUARD_TEST_LANG = 'ko' }
    Assert-Equal 'ko' (Get-HookLang $plug (New-L10nHome 'en') $e) 'hook'
    Assert-Equal 'ko' (Get-LinkLang $plug (New-L10nHome 'en') $e) 'check-link'
    Assert-Equal 'ko' (Get-EngineLang $plug (New-L10nHome 'en') $e) 'check-package'
}

Invoke-Case 'L10N-02 test lang (ii): config ko + PCGUARD_TEST_LANG=en -> en (hook, check-link, check-package)' {
    $plug = New-L10nPluginCopy
    $e = @{ PCGUARD_TEST_LANG = 'en' }
    Assert-Equal 'en' (Get-HookLang $plug (New-L10nHome 'ko') $e) 'hook'
    Assert-Equal 'en' (Get-LinkLang $plug (New-L10nHome 'ko') $e) 'check-link'
    Assert-Equal 'en' (Get-EngineLang $plug (New-L10nHome 'ko') $e) 'check-package'
}

Invoke-Case 'L10N-02 test lang (iii): PCGUARD_TEST_LANG fr / EN / empty is ignored -> config decides' {
    $plug = New-L10nPluginCopy
    foreach ($bad in @('fr', 'EN', '')) {
        $e = @{ PCGUARD_TEST_LANG = $bad }
        Assert-Equal 'en' (Get-HookLang $plug (New-L10nHome 'en') $e) ('hook, config en, variable [' + $bad + ']')
        Assert-Equal 'ko' (Get-HookLang $plug (New-L10nHome 'ko') $e) ('hook, config ko, variable [' + $bad + ']')
        Assert-Equal 'en' (Get-LinkLang $plug (New-L10nHome 'en') $e) ('check-link, config en, variable [' + $bad + ']')
        Assert-Equal 'ko' (Get-LinkLang $plug (New-L10nHome 'ko') $e) ('check-link, config ko, variable [' + $bad + ']')
        Assert-Equal 'en' (Get-EngineLang $plug (New-L10nHome 'en') $e) ('check-package, config en, variable [' + $bad + ']')
        Assert-Equal 'ko' (Get-EngineLang $plug (New-L10nHome 'ko') $e) ('check-package, config ko, variable [' + $bad + ']')
    }
    # no config at all: the variable that is ignored leaves the defaults file / ko in charge
    $plugEn = New-L10nPluginCopy $DefEn
    Assert-Equal 'en' (Get-HookLang $plugEn (New-L10nHome) @{ PCGUARD_TEST_LANG = 'fr' }) 'hook, defaults en, variable fr'
    Assert-Equal 'ko' (Get-HookLang $plug (New-L10nHome) @{ PCGUARD_TEST_LANG = '' }) 'hook, no defaults, empty variable'
}

Invoke-Case 'L10N-02 test lang (iv): defaults file en (public edition root) + PCGUARD_TEST_LANG=ko -> ko, also with a broken config' {
    $plugEn = New-L10nPluginCopy $DefEn
    $e = @{ PCGUARD_TEST_LANG = 'ko' }
    Assert-Equal 'ko' (Get-HookLang $plugEn (New-L10nHome) $e) 'hook, empty home'
    Assert-Equal 'ko' (Get-HookLang $plugEn (New-L10nHome '' '{ broken json') $e) 'hook, broken config (HX-01 path)'
    Assert-Equal 'ko' (Get-LinkLang $plugEn (New-L10nHome) $e) 'check-link'
    Assert-Equal 'ko' (Get-EngineLang $plugEn (New-L10nHome) $e) 'check-package'
    Assert-Equal 'en' (Get-EngineLang $plugEn (New-L10nHome) @{}) 'without the variable the defaults file still gives en'
}

Complete-Tests
