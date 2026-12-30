. "$PSScriptRoot\lib\testlib.ps1"

# t_leak_check.ps1 - tests for tools\release\leak_check.ps1 (PowerShell 5.1, pure ASCII).
#
# All test values are generated at runtime and written to a values file under
# a temp folder outside the repository. Assertion messages never contain them.
# Email-shaped and path-shaped samples are built from fragments at runtime so
# that this file itself stays clean for the checker.
# Temp folders are left in place (nothing is deleted).

$ErrorActionPreference = 'Stop'

$script:KitRoot = Split-Path -Parent $PSScriptRoot
$script:Checker = Join-Path $script:KitRoot 'tools\release\leak_check.ps1'
$script:PsExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$script:Utf8 = New-Object System.Text.UTF8Encoding($false)
$script:Rng = New-Object System.Random ([Guid]::NewGuid().GetHashCode())
$script:CanaryIds = @('wt-file', 'wt-name', 'wt-utf16', 'wt-cp949', 'wt-zip', 'wt-escaped',
    'hist-deleted', 'meta-author', 'meta-committer', 'meta-message', 'meta-tag', 'ref-branch',
    'case', 'enc-base64', 'enc-html', 'enc-percent', 'enc-fullwidth', 'enc-nfd', 'wt-gzip')
$script:At = [string][char]64
$script:Bs = [string][char]92

$runId = (Get-Date).ToString('yyyyMMddHHmmss') + '-' + [Guid]::NewGuid().ToString('N').Substring(0, 6)
if ($env:PCGUARD_TEST_TMP) {
    $script:Work = Join-Path $env:PCGUARD_TEST_TMP ('leak-' + $runId)
} else {
    $script:Work = Join-Path $env:TEMP ('pcguard-test-' + $runId)
}
New-Item -ItemType Directory -Force -Path $script:Work | Out-Null
$shown = $script:Work
if ($shown.StartsWith($env:TEMP, [StringComparison]::OrdinalIgnoreCase)) { $shown = '%TEMP%' + $shown.Substring($env:TEMP.TrimEnd('\').Length) }
Write-Host ('INFO work dir ' + $shown)
$script:NoHooks = Join-Path $script:Work 'nohooks'
New-Item -ItemType Directory -Force -Path $script:NoHooks | Out-Null

# ------------------------------------------------------------ helpers

function New-Token([string]$alphabet, [int]$n) {
    $sb = New-Object System.Text.StringBuilder
    for ($i = 0; $i -lt $n; $i++) { [void]$sb.Append($alphabet[$script:Rng.Next($alphabet.Length)]) }
    return $sb.ToString()
}

function Format-ProcArg([string]$a) {
    if ($a.Length -gt 0 -and $a -notmatch '[\s"]') { return $a }
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append('"')
    $bs = 0
    foreach ($ch in $a.ToCharArray()) {
        if ($ch -eq [char]92) { $bs++; continue }
        if ($ch -eq [char]34) { [void]$sb.Append([char]92, (2 * $bs + 1)); [void]$sb.Append([char]34); $bs = 0; continue }
        if ($bs -gt 0) { [void]$sb.Append([char]92, $bs); $bs = 0 }
        [void]$sb.Append($ch)
    }
    if ($bs -gt 0) { [void]$sb.Append([char]92, (2 * $bs)) }
    [void]$sb.Append('"')
    return $sb.ToString()
}

function Invoke-Proc([string]$exe, [string[]]$argv, [string]$cwd) {
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $exe
    $psi.Arguments = (@($argv | ForEach-Object { Format-ProcArg $_ }) -join ' ')
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.RedirectStandardInput = $true
    $psi.CreateNoWindow = $true
    $psi.StandardOutputEncoding = $script:Utf8
    $psi.StandardErrorEncoding = $script:Utf8
    if ($cwd) { $psi.WorkingDirectory = $cwd }
    if ($psi.EnvironmentVariables.ContainsKey('PSModulePath')) { $psi.EnvironmentVariables.Remove('PSModulePath') }
    $p = [System.Diagnostics.Process]::Start($psi)
    $errTask = $p.StandardError.ReadToEndAsync()
    $p.StandardInput.Close()
    $out = $p.StandardOutput.ReadToEnd()
    $p.WaitForExit()
    return @{ Code = $p.ExitCode; Out = $out; Err = $errTask.Result }
}

function Invoke-Checker([string[]]$argv) {
    $all = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', $script:Checker) + $argv
    $r = Invoke-Proc $script:PsExe $all $null
    # The checker leaves its control workspace behind and says how it is called; Complete-Tests removes these.
    foreach ($m in [regex]::Matches([string]$r.Err, 'control workspace %TEMP%\\(pcguard-leak-[0-9a-f-]+)')) { $global:PcgTestFolders.Add((Join-Path $env:TEMP $m.Groups[1].Value)) }
    $r.Json = $null
    try { $r.Json = $r.Out | ConvertFrom-Json } catch { $r.Json = $null }
    return $r
}

function Invoke-TGit([string]$dir, [string[]]$argv) {
    $cfg = @('-C', $dir, '-c', ('core.hooksPath=' + $script:NoHooks), '-c', 'commit.gpgsign=false',
        '-c', 'core.autocrlf=false', '-c', 'user.name=pcguard-oss maintainer',
        '-c', 'user.email=maintainer@pcguard-oss.invalid')
    $r = Invoke-Proc 'git' ($cfg + $argv) $null
    if ($r.Code -ne 0) { throw ('git step failed: ' + $argv[0]) }
    return $r.Out
}

function Write-Text([string]$path, [string]$text) {
    $dir = Split-Path -Parent $path
    if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
    [System.IO.File]::WriteAllBytes($path, $script:Utf8.GetBytes($text))
}

function New-Fixture([string]$name) {
    $dir = Join-Path $script:Work $name
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    $r = Invoke-Proc 'git' @('-c', 'init.defaultBranch=main', 'init', '-q', $dir) $null
    if ($r.Code -ne 0) { throw 'git init failed' }
    Write-Text (Join-Path $dir '.gitignore') ".claude/`n.env*`n"
    Write-Text (Join-Path $dir 'README.txt') "fixture repository`n"
    return $dir
}

function Get-AllText($r) { return ([string]$r.Out + "`n" + [string]$r.Err) }

function Test-ContainsAny([string]$text, [string[]]$needles) {
    foreach ($n in $needles) {
        if ([string]::IsNullOrEmpty($n)) { continue }
        if ($text.IndexOf($n, [StringComparison]::OrdinalIgnoreCase) -ge 0) { return $true }
    }
    return $false
}

function ConvertTo-JsonEscaped([string]$s) {
    return (-join @(foreach ($ch in $s.ToCharArray()) { '\u{0:x4}' -f [int]$ch }))
}

# ------------------------------------------------------------ test values

$script:ValCanary = 'cnry' + (New-Token 'abcdefghijklmnopqrstuvwxyz' 10)
$script:ValHangul = -join @(for ($i = 0; $i -lt 4; $i++) { [string][char](0xAC00 + $script:Rng.Next(11172)) })
$script:ValShort = New-Token 'qxzjvk' 3
$script:ValBlock = 'blk' + (New-Token 'abcdefghijklmnopqrstuvwxyz' 10)
$script:LineCanary = 2
$script:LineHangul = 3
$script:LineShort = 4
$script:LineBlock = 5
$tab = [string][char]9
$valuesText = '# generated test values' + "`n" +
    'CANARY' + $tab + 'canary' + $tab + $script:ValCanary + "`n" +
    'CANARY' + $tab + 'canary' + $tab + $script:ValHangul + "`n" +
    'BLOCK' + $tab + 'name' + $tab + $script:ValShort + "`n" +
    'BLOCK' + $tab + 'term' + $tab + $script:ValBlock + "`n" +
    'this line is malformed' + "`n"
$script:ValuesFile = Join-Path $script:Work 'values.tsv'
Write-Text $script:ValuesFile $valuesText
$script:Secrets = @($script:ValCanary, $script:ValHangul, $script:ValShort, $script:ValBlock,
    (ConvertTo-JsonEscaped $script:ValHangul))

# ------------------------------------------------------------ cases

$script:FullRun = $null

# Full mode needs a git work tree. The body repository is one and is scanned as it is. The public
# edition (made by tools\export-oss.ps1) has no .git, so the same full-mode checks run on a copy of
# the kit's files committed into a temporary repository under the work folder (local identity,
# no hooks). The checker's own strength is not reduced: the same 19 canary locations, the same
# clean control and the same layers are required in both cases.
$script:FullTarget = $script:KitRoot
if (-not (Test-Path -LiteralPath (Join-Path $script:KitRoot '.git'))) {
    $copy = Join-Path $script:Work 'kit-copy'
    foreach ($f in (Get-ChildItem -LiteralPath $script:KitRoot -Recurse -File -Force)) {
        $rel = $f.FullName.Substring($script:KitRoot.Length).TrimStart('\')
        if ($rel -eq '.git' -or $rel.StartsWith('.git\')) { continue }
        $to = Join-Path $copy $rel
        $parent = Split-Path -Parent $to
        if (-not (Test-Path -LiteralPath $parent)) { New-Item -ItemType Directory -Force -Path $parent | Out-Null }
        [System.IO.File]::Copy($f.FullName, $to)
    }
    $ri = Invoke-Proc 'git' @('-c', 'init.defaultBranch=main', 'init', '-q', $copy) $null
    if ($ri.Code -ne 0) { throw 'git init for the kit copy failed' }
    Invoke-TGit $copy @('config', '--local', 'user.name', 'pcguard-oss maintainer') | Out-Null
    Invoke-TGit $copy @('config', '--local', 'user.email', 'maintainer@pcguard-oss.invalid') | Out-Null
    Invoke-TGit $copy @('add', '-A') | Out-Null
    Invoke-TGit $copy @('commit', '-q', '-m', 'copy of the kit files') | Out-Null
    $script:FullTarget = $copy
    Write-Host 'INFO no .git in the kit folder (public edition): full mode runs on a committed copy of its files'
}

Invoke-Case 'full mode on the kit repo: all 19 canary locations true' {
    $script:FullRun = Invoke-Checker @('-ValuesFile', $script:ValuesFile, '-RepoPath', $script:FullTarget)
    Assert-True ($null -ne $script:FullRun.Json) 'checker stdout is not one JSON object'
    Assert-True ($script:FullRun.Code -eq 0 -or $script:FullRun.Code -eq 1) 'full mode exit code is not 0 or 1'
    $results = $script:FullRun.Json.canary.results
    Assert-Equal 19 @($results.PSObject.Properties).Count 'canary.results key count'
    foreach ($id in $script:CanaryIds) {
        Assert-True ($results.$id -eq $true) ('canary location not proven: ' + $id)
    }
}

Invoke-Case 'full mode on the kit repo: clean control has zero false hits' {
    Assert-True ($null -ne $script:FullRun -and $null -ne $script:FullRun.Json) 'full run missing'
    Assert-Equal 0 ([int]$script:FullRun.Json.canary.clean_false_hits) 'clean_false_hits'
    $layers = @($script:FullRun.Json.scanned_layers) -join ','
    Assert-Equal 'worktree,containers,history_blobs,commit_meta,refs,paths' $layers 'scanned_layers'
    Assert-True ([string]$script:FullRun.Json.target_head -match '^[0-9a-f]{40,64}$') 'target_head is not a full hash'
}

Invoke-Case 'stdout and stderr never contain a test value' {
    Assert-True ($null -ne $script:FullRun) 'full run missing'
    Assert-True (-not (Test-ContainsAny (Get-AllText $script:FullRun) $script:Secrets)) 'a test value appeared in checker output'
    Assert-True ((Get-AllText $script:FullRun) -match 'malformed values line') 'malformed line was not reported'
}

Invoke-Case 'values file inside the scanned repo is usage_error' {
    $fx = New-Fixture 'fx-inside'
    Invoke-TGit $fx @('add', '-A') | Out-Null
    Invoke-TGit $fx @('commit', '-q', '-m', 'init') | Out-Null
    $inner = Join-Path $fx 'values.tsv'
    Write-Text $inner $valuesText
    $r = Invoke-Checker @('-ValuesFile', $inner, '-RepoPath', $fx)
    Assert-Equal 2 $r.Code 'exit code for values file inside repo'
    Assert-Equal 'usage_error' ([string]$r.Json.result) 'result for values file inside repo'
    $sneaky = (Join-Path $fx 'sub\..\VALUES-MISSING.tsv').ToUpperInvariant()
    $r2 = Invoke-Checker @('-ValuesFile', $sneaky, '-RepoPath', $fx)
    Assert-Equal 2 $r2.Code 'exit code for a non-existing, case-changed path inside repo'
    Assert-True ((Get-AllText $r2) -match 'outside the scanned repository') 'containment must be checked before existence'
    Assert-True (-not (Test-ContainsAny (Get-AllText $r) $script:Secrets)) 'a test value appeared in output'
}

Invoke-Case 'empty or comment-only values file is usage_error' {
    $empty = Join-Path $script:Work 'empty.tsv'
    [System.IO.File]::WriteAllBytes($empty, (New-Object byte[] 0))
    $r = Invoke-Checker @('-ValuesFile', $empty, '-RepoPath', $script:FullTarget)
    Assert-Equal 2 $r.Code 'exit code for empty values file'
    Assert-Equal 'usage_error' ([string]$r.Json.result) 'result for empty values file'
    $comments = Join-Path $script:Work 'comments.tsv'
    Write-Text $comments "# nothing here`n`n"
    $r2 = Invoke-Checker @('-ValuesFile', $comments, '-RepoPath', $script:FullTarget)
    Assert-Equal 2 $r2.Code 'exit code for comment-only values file'
    $r3 = Invoke-Checker @('-ValuesFile', (Join-Path $script:Work 'does-not-exist.tsv'), '-RepoPath', $script:FullTarget)
    Assert-Equal 2 $r3.Code 'exit code for missing values file'
}

Invoke-Case 'mode flags: both or neither is usage_error' {
    $r = Invoke-Checker @('-PatternsOnly', '-ValuesFile', $script:ValuesFile, '-RepoPath', $script:FullTarget)
    Assert-Equal 2 $r.Code 'exit code with both mode flags'
    Assert-Equal 'usage_error' ([string]$r.Json.result) 'result with both mode flags'
    $r2 = Invoke-Checker @('-RepoPath', $script:FullTarget)
    Assert-Equal 2 $r2.Code 'exit code with no mode flag'
    $r3 = Invoke-Checker @('-ValuesFile', $script:ValuesFile, '-Staged', '-RepoPath', $script:FullTarget)
    Assert-Equal 2 $r3.Code 'exit code for -Staged without -PatternsOnly'
}

Invoke-Case 'planted BLOCK value in a file and in deleted history is found' {
    $fx = New-Fixture 'fx-planted'
    Write-Text (Join-Path $fx 'notes.txt') ("first line`nsee " + $script:ValBlock + " here`n")
    Invoke-TGit $fx @('add', '-A') | Out-Null
    Invoke-TGit $fx @('commit', '-q', '-m', 'add notes') | Out-Null
    $src = Join-Path $script:Work 'gone-src.txt'
    Write-Text $src ('old record ' + $script:ValBlock + "`n")
    $sha = (Invoke-TGit $fx @('hash-object', '-w', '--no-filters', $src)).Trim()
    Invoke-TGit $fx @('update-index', '--add', '--cacheinfo', ('100644,' + $sha + ',gone.txt')) | Out-Null
    Invoke-TGit $fx @('commit', '-q', '-m', 'add gone') | Out-Null
    Invoke-TGit $fx @('update-index', '--force-remove', 'gone.txt') | Out-Null
    Invoke-TGit $fx @('commit', '-q', '-m', 'remove gone') | Out-Null
    $r = Invoke-Checker @('-ValuesFile', $script:ValuesFile, '-RepoPath', $fx)
    Assert-Equal 1 $r.Code 'exit code with a planted BLOCK value'
    Assert-Equal 'fail' ([string]$r.Json.result) 'result with a planted BLOCK value'
    $hits = @($r.Json.hits)
    $wt = @($hits | Where-Object { $_.layer -eq 'worktree' -and $_.values_line -eq $script:LineBlock -and $_.location -eq 'file:notes.txt:L2' -and $_.grade -eq 'BLOCK' })
    Assert-Equal 1 $wt.Count 'worktree hit with values_line and location'
    $hist = @($hits | Where-Object { $_.layer -eq 'history_blobs' -and $_.values_line -eq $script:LineBlock -and $_.location -match '^blob:[0-9a-f]{12}:gone\.txt:L1$' })
    Assert-Equal 1 $hist.Count 'history_blobs hit for the deleted file'
    Assert-Equal 3 ([int]$r.Json.commits_scanned) 'commits_scanned'
    Assert-True (-not (Test-ContainsAny (Get-AllText $r) $script:Secrets)) 'a test value appeared in output'
}

Invoke-Case 'fixture with .gitmodules fails the pre-check' {
    $fx = New-Fixture 'fx-modules'
    Invoke-TGit $fx @('add', '-A') | Out-Null
    Invoke-TGit $fx @('commit', '-q', '-m', 'init') | Out-Null
    $base = Invoke-Checker @('-PatternsOnly', '-RepoPath', $fx)
    Assert-Equal 'pass' ([string]$base.Json.result) 'baseline fixture should pass'
    Write-Text (Join-Path $fx '.gitmodules') "[submodule `"lib`"]`n`tpath = lib`n`turl = ./lib`n"
    $r = Invoke-Checker @('-PatternsOnly', '-RepoPath', $fx)
    Assert-Equal 1 $r.Code 'exit code with .gitmodules'
    Assert-Equal 'fail' ([string]$r.Json.result) 'result with .gitmodules'
    Assert-True (@($r.Json.precheck_failures) -contains 'gitmodules_present') 'gitmodules_present not reported'
}

Invoke-Case 'patterns-only finds a runtime-built email and never prints it' {
    $fx = New-Fixture 'fx-email'
    $email = 'u' + (New-Token 'abcdefghijklmnopqrstuvwxyz' 8) + $script:At + 'mail' + (New-Token 'abcdefghijklmnopqrstuvwxyz' 5) + '.org'
    Write-Text (Join-Path $fx 'contact.txt') ("write to " + $email + " today`n")
    Write-Text (Join-Path $fx ($email + '.txt')) "named after an address`n"
    $r = Invoke-Checker @('-PatternsOnly', '-RepoPath', $fx)
    Assert-Equal 1 $r.Code 'exit code with an email in a file'
    $ph = @($r.Json.pattern_hits)
    $content = @($ph | Where-Object { $_.pattern -eq 'email' -and $_.grade -eq 'BLOCK' -and $_.location -eq 'file:contact.txt:L1' })
    Assert-Equal 1 $content.Count 'email content hit'
    $named = @($ph | Where-Object { $_.pattern -eq 'email' -and $_.location -eq 'name:<redacted>' })
    Assert-Equal 1 $named.Count 'email file name hit with redacted location'
    Assert-True (-not (Test-ContainsAny (Get-AllText $r) @($email))) 'the email text appeared in output'
    Assert-Equal 0 @($r.Json.canary.results.PSObject.Properties).Count 'patterns-only canary.results must be empty'
}

Invoke-Case 'patterns-only: user folder path, CGNAT IP and allowlisted email' {
    $fx = New-Fixture 'fx-types'
    $userPath = 'C:' + $script:Bs + 'Users' + $script:Bs + 'u' + (New-Token 'abcdefghijklmnopqrstuvwxyz' 6) + $script:Bs + 'notes'
    $okPath = 'C:' + $script:Bs + 'Users' + $script:Bs + '<USER>' + $script:Bs + 'notes'
    $cgnat = '100.' + (64 + $script:Rng.Next(64)) + '.' + $script:Rng.Next(256) + '.' + (1 + $script:Rng.Next(254))
    $allowed = 'student.test' + $script:At + 'example.com'
    Write-Text (Join-Path $fx 'a.txt') ("path " + $userPath + "`n")
    Write-Text (Join-Path $fx 'b.txt') ("path " + $okPath + " and " + $allowed + "`n")
    Write-Text (Join-Path $fx 'c.txt') ("host " + $cgnat + "`n")
    $r = Invoke-Checker @('-PatternsOnly', '-RepoPath', $fx)
    $ph = @($r.Json.pattern_hits)
    Assert-Equal 1 @($ph | Where-Object { $_.pattern -eq 'user_folder_path' -and $_.location -eq 'file:a.txt:L1' }).Count 'user folder path hit'
    Assert-Equal 0 @($ph | Where-Object { $_.location -like 'file:b.txt*' -and $_.grade -eq 'BLOCK' }).Count 'placeholder path and allowlisted email must not BLOCK'
    Assert-Equal 1 @($ph | Where-Object { $_.pattern -eq 'cgnat_ip' -and $_.grade -eq 'BLOCK' }).Count 'CGNAT IP hit'
    Assert-True (-not (Test-ContainsAny (Get-AllText $r) @($userPath, $cgnat))) 'matched text appeared in output'
}

Invoke-Case '-Folder: a plain folder without git is scanned for type patterns (worktree layer only)' {
    $dir = Join-Path $script:Work 'plain-folder'
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    Write-Text (Join-Path $dir '.gitignore') ".claude/`n.env*`n"
    Write-Text (Join-Path $dir 'a.txt') "plain sentence`n"
    Assert-True (-not (Test-Path -LiteralPath (Join-Path $dir '.git'))) 'the fixture must not be a git repository'
    $base = Invoke-Checker @('-PatternsOnly', '-Folder', $dir)
    Assert-Equal 0 $base.Code 'exit code for a clean plain folder'
    Assert-Equal 'pass' ([string]$base.Json.result) 'result for a clean plain folder'
    Assert-Equal 'worktree' (@($base.Json.scanned_layers) -join ',') 'scanned_layers in folder mode'
    $email = 'u' + (New-Token 'abcdefghijklmnopqrstuvwxyz' 8) + $script:At + 'mail' + (New-Token 'abcdefghijklmnopqrstuvwxyz' 5) + '.org'
    $userPath = 'C:' + $script:Bs + 'Users' + $script:Bs + 'u' + (New-Token 'abcdefghijklmnopqrstuvwxyz' 6) + $script:Bs + 'notes'
    Write-Text (Join-Path $dir 'sub\contact.txt') ("write to " + $email + " today`n")
    Write-Text (Join-Path $dir 'path.txt') ("see " + $userPath + "`n")
    New-Item -ItemType Directory -Force -Path (Join-Path $dir '.git') | Out-Null
    Write-Text (Join-Path $dir '.git\inside.txt') ("hidden " + $email + "`n")
    $r = Invoke-Checker @('-PatternsOnly', '-Folder', $dir)
    Assert-Equal 1 $r.Code 'exit code with an email in a plain folder'
    $ph = @($r.Json.pattern_hits)
    Assert-Equal 1 @($ph | Where-Object { $_.pattern -eq 'email' -and $_.grade -eq 'BLOCK' -and $_.location -eq 'file:sub/contact.txt:L1' }).Count 'email hit in a sub folder'
    Assert-Equal 1 @($ph | Where-Object { $_.pattern -eq 'user_folder_path' -and $_.location -eq 'file:path.txt:L1' }).Count 'user folder path hit'
    Assert-Equal 0 @($ph | Where-Object { $_.location -like '*inside.txt*' }).Count 'the top-level .git folder must be skipped'
    Assert-True (-not (Test-ContainsAny (Get-AllText $r) @($email, $userPath))) 'matched text appeared in output'
}

Invoke-Case '-Folder: precheck still applies and bad option combinations are usage_error' {
    $dir = Join-Path $script:Work 'plain-folder-nogi'
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    Write-Text (Join-Path $dir 'a.txt') "plain sentence`n"
    $r = Invoke-Checker @('-PatternsOnly', '-Folder', $dir)
    Assert-Equal 1 $r.Code 'exit code for a plain folder without .gitignore'
    Assert-True (@($r.Json.precheck_failures) -contains 'gitignore_missing') 'gitignore_missing not reported in folder mode'
    $r1 = Invoke-Checker @('-Folder', $dir)
    Assert-Equal 2 $r1.Code 'exit code for -Folder without -PatternsOnly'
    $r2 = Invoke-Checker @('-PatternsOnly', '-Folder', $dir, '-RepoPath', $script:FullTarget)
    Assert-Equal 2 $r2.Code 'exit code for -Folder with -RepoPath'
    $r3 = Invoke-Checker @('-PatternsOnly', '-Staged', '-Folder', $dir)
    Assert-Equal 2 $r3.Code 'exit code for -Folder with -Staged'
    $r4 = Invoke-Checker @('-PatternsOnly', '-Folder', (Join-Path $script:Work 'no-such-folder'))
    Assert-Equal 2 $r4.Code 'exit code for a missing folder'
    $r5 = Invoke-Checker @('-ValuesFile', $script:ValuesFile, '-Folder', $dir)
    Assert-Equal 2 $r5.Code 'exit code for -Folder with -ValuesFile'
}

Complete-Tests
