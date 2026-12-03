. "$PSScriptRoot\lib\testlib.ps1"

# t_precommit.ps1 - tests for .githooks\pre-commit (PowerShell 5.1, pure ASCII).
#
# Each case builds a fixture repository under a temp folder and commits with
# core.hooksPath pointing at the kit's .githooks folder for that one command.
# The kit repository's own git config is never changed.
# Email-shaped and path-shaped samples are built from fragments at runtime.
# Temp folders are left in place (nothing is deleted).

$ErrorActionPreference = 'Stop'

$script:KitRoot = Split-Path -Parent $PSScriptRoot
$script:HooksDir = (Join-Path $script:KitRoot '.githooks').Replace([string][char]92, '/')
$script:Utf8 = New-Object System.Text.UTF8Encoding($false)
$script:Rng = New-Object System.Random ([Guid]::NewGuid().GetHashCode())
$script:At = [string][char]64
$script:Bs = [string][char]92
$script:Maint = 'maintainer' + $script:At + 'pcguard-oss.invalid'

$runId = (Get-Date).ToString('yyyyMMddHHmmss') + '-' + [Guid]::NewGuid().ToString('N').Substring(0, 6)
if ($env:PCGUARD_TEST_TMP) {
    $script:Work = Join-Path $env:PCGUARD_TEST_TMP ('precommit-' + $runId)
} else {
    $script:Work = Join-Path $env:TEMP ('pcguard-test-' + $runId)
}
New-Item -ItemType Directory -Force -Path $script:Work | Out-Null
$shown = $script:Work
if ($shown.StartsWith($env:TEMP, [StringComparison]::OrdinalIgnoreCase)) { $shown = '%TEMP%' + $shown.Substring($env:TEMP.TrimEnd('\').Length) }
Write-Host ('INFO work dir ' + $shown + ' (left in place)')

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

function Invoke-Git([string[]]$argv) {
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = 'git'
    $psi.Arguments = (@($argv | ForEach-Object { Format-ProcArg $_ }) -join ' ')
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.RedirectStandardInput = $true
    $psi.CreateNoWindow = $true
    $psi.StandardOutputEncoding = $script:Utf8
    $psi.StandardErrorEncoding = $script:Utf8
    if ($psi.EnvironmentVariables.ContainsKey('PSModulePath')) { $psi.EnvironmentVariables.Remove('PSModulePath') }
    $p = [System.Diagnostics.Process]::Start($psi)
    $errTask = $p.StandardError.ReadToEndAsync()
    $p.StandardInput.Close()
    $out = $p.StandardOutput.ReadToEnd()
    $p.WaitForExit()
    return @{ Code = $p.ExitCode; Out = $out; Err = $errTask.Result }
}

function Write-Text([string]$path, [string]$text) {
    [System.IO.File]::WriteAllBytes($path, $script:Utf8.GetBytes($text))
}

function New-Fixture([string]$name) {
    $dir = Join-Path $script:Work $name
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    $r = Invoke-Git @('-c', 'init.defaultBranch=main', 'init', '-q', $dir)
    if ($r.Code -ne 0) { throw 'git init failed' }
    Write-Text (Join-Path $dir '.gitignore') ".claude/`n.env*`n"
    Write-Text (Join-Path $dir 'README.txt') "fixture repository`n"
    return $dir
}

function Invoke-HookedCommit([string]$dir, [string]$email, [string]$msg) {
    $r = Invoke-Git @('-C', $dir, 'add', '-A')
    if ($r.Code -ne 0) { throw 'git add failed' }
    return (Invoke-Git @('-C', $dir, '-c', ('core.hooksPath=' + $script:HooksDir),
            '-c', 'user.name=pcguard-oss maintainer', '-c', ('user.email=' + $email),
            '-c', 'commit.gpgsign=false', '-c', 'core.autocrlf=false', 'commit', '-q', '-m', $msg))
}

function Get-CommitCount([string]$dir) {
    $r = Invoke-Git @('-C', $dir, 'rev-list', '--count', 'HEAD')
    if ($r.Code -ne 0) { return 0 }
    return [int]$r.Out.Trim()
}

function Get-AllText($r) { return ([string]$r.Out + "`n" + [string]$r.Err) }

Invoke-Case 'clean first commit passes the hook' {
    $fx = New-Fixture 'pc-clean'
    $r = Invoke-HookedCommit $fx $script:Maint 'init'
    Assert-Equal 0 $r.Code 'commit exit code for a clean fixture'
    Assert-Equal 1 (Get-CommitCount $fx) 'commit count after clean commit'
    Write-Text (Join-Path $fx 'more.txt') "plain sentence for a second commit`n"
    $r2 = Invoke-HookedCommit $fx $script:Maint 'second'
    Assert-Equal 0 $r2.Code 'commit exit code for a clean second commit'
    Assert-Equal 2 (Get-CommitCount $fx) 'commit count after second commit'
}

Invoke-Case 'staged file with an email is blocked' {
    $fx = New-Fixture 'pc-email'
    Assert-Equal 0 (Invoke-HookedCommit $fx $script:Maint 'init').Code 'initial clean commit'
    $email = 'u' + (New-Token 'abcdefghijklmnopqrstuvwxyz' 8) + $script:At + 'mail' + (New-Token 'abcdefghijklmnopqrstuvwxyz' 5) + '.org'
    Write-Text (Join-Path $fx 'contact.txt') ("reach me at " + $email + "`n")
    $r = Invoke-HookedCommit $fx $script:Maint 'add contact'
    Assert-True ($r.Code -ne 0) 'commit with an email should be blocked'
    Assert-Equal 1 (Get-CommitCount $fx) 'blocked commit must not be created'
    $all = Get-AllText $r
    Assert-True ($all -match 'pattern=email') 'hook output should name the email pattern'
    Assert-True ($all -match 'staged:contact\.txt:L1') 'hook output should name the location'
    Assert-True ($all.IndexOf($email, [StringComparison]::OrdinalIgnoreCase) -lt 0) 'the email text appeared in hook output'
}

Invoke-Case 'staged user folder path is blocked' {
    $fx = New-Fixture 'pc-userpath'
    $userPath = 'C:' + $script:Bs + 'Users' + $script:Bs + 'u' + (New-Token 'abcdefghijklmnopqrstuvwxyz' 6) + $script:Bs + 'Desktop'
    Write-Text (Join-Path $fx 'setup.txt') ("open " + $userPath + " first`n")
    $r = Invoke-HookedCommit $fx $script:Maint 'add setup'
    Assert-True ($r.Code -ne 0) 'commit with a user folder path should be blocked'
    Assert-Equal 0 (Get-CommitCount $fx) 'blocked first commit must not be created'
    $all = Get-AllText $r
    Assert-True ($all -match 'pattern=user_folder_path') 'hook output should name the user folder pattern'
    Assert-True ($all.IndexOf($userPath, [StringComparison]::OrdinalIgnoreCase) -lt 0) 'the path text appeared in hook output'
}

Invoke-Case 'author email outside the allowlist is blocked' {
    $fx = New-Fixture 'pc-author'
    $email = 'u' + (New-Token 'abcdefghijklmnopqrstuvwxyz' 8) + $script:At + 'example.test'
    $r = Invoke-HookedCommit $fx $email 'init'
    Assert-True ($r.Code -ne 0) 'commit with a non-allowlisted author email should be blocked'
    Assert-Equal 0 (Get-CommitCount $fx) 'blocked commit must not be created'
    $all = Get-AllText $r
    Assert-True ($all -match 'pattern=email layer=commit_meta at ident:author') 'hook output should name the author ident'
    Assert-True ($all.IndexOf($email, [StringComparison]::OrdinalIgnoreCase) -lt 0) 'the email text appeared in hook output'
}

Complete-Tests
