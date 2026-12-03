. "$PSScriptRoot\lib\testlib.ps1"
. "$PSScriptRoot\samples\hook\hookharness.ps1"

# t_hook_h1.ps1 - T-H1: H1-01 name check, H1-02 content check, H1-03 broad add, push, git -C, control cases.
# Every case runs hooks\guard.ps1 the way hooks.json wires it (child powershell.exe, UTF-8 bytes on stdin).
# Secret-shaped values are assembled at run time and only written into throw-away repositories.

function Invoke-Hook {
    param([string]$Command, [string]$Cwd, [string]$HomeDir = '', [hashtable]$Env = @{}, [string]$Session = 'sess-1', [string]$AgentId = '', [string]$AgentType = '')
    if ([string]::IsNullOrEmpty($HomeDir)) { $HomeDir = New-TestHome }
    $json = New-HookJson -Command $Command -Cwd $Cwd -Session $Session -AgentId $AgentId -AgentType $AgentType
    $r = Invoke-Guard -InputText $json -HomeDir $HomeDir -Env $Env
    $r['Home'] = $HomeDir
    return $r
}

function Assert-Denied {
    param($R, [string]$What)
    Assert-True (-not $R.TimedOut) ($What + ': guard timed out')
    Assert-Equal 0 $R.Code ($What + ': exit code')
    Assert-Equal 'deny' (Get-Decision $R) ($What + ': decision')
    Assert-True ((Get-Reason $R).Contains('/plugin disable pcguard-oss')) ($What + ': reason names the escape hatch')
}

function Assert-Passed {
    param($R, [string]$What)
    Assert-True (-not $R.TimedOut) ($What + ': guard timed out')
    Assert-Equal 0 $R.Code ($What + ': exit code')
    Assert-True ($null -eq (Get-Decision $R)) ($What + ': expected no decision')
}

$emailLike = 'student.test@example.com'
$secretMarker = 'A1b2A1b2A1b2'

# --- H1-01 names ---------------------------------------------------------------------------

Invoke-Case 'H1-01 settings.local.json staged -> git commit denied' {
    $repo = New-TestRepo 'r-settings' @{ '.claude/settings.local.json' = '{}'; 'README.md' = 'hello' } -Stage
    $r = Invoke-Hook 'git commit -m "add settings"' $repo
    Assert-Denied $r 'settings.local.json'
    Assert-True ((Get-Reason $r).Contains('.claude/settings.local.json')) 'reason names the file'
    Assert-True ((Get-Reason $r).Contains('H1-01')) 'reason names the rule'
    $ev = @(Read-Events $r.Home)
    Assert-Equal 1 $ev.Count 'one event row'
    Assert-Equal 'hook_block' $ev[0].kind 'event kind'
    Assert-Equal 'H1' $ev[0].hook 'event hook'
    Assert-Equal 'H1-01' $ev[0].rule_id 'event rule_id'
    Assert-Equal 'Bash' $ev[0].tool_name 'event tool_name'
}

foreach ($sensName in @('.env', 'server.pem', 'private.key', 'id_rsa', 'deep/dir/.ENV.local')) {
    Invoke-Case ("H1-01 '$sensName' staged -> git commit denied") {
        $repo = New-TestRepo 'r-name' @{ $sensName = 'x'; 'README.md' = 'hello' } -Stage
        $r = Invoke-Hook 'git commit -m "x"' $repo
        Assert-Denied $r $sensName
        Assert-True ((Get-Reason $r).Contains($sensName)) 'reason names the file'
    }
}

Invoke-Case 'H1-01 PowerShell tool name is covered the same way' {
    $repo = New-TestRepo 'r-ps' @{ '.env' = 'x' } -Stage
    $json = New-HookJson -Command 'git commit -m x' -Cwd $repo -Tool 'PowerShell'
    $r = Invoke-Guard -InputText $json -HomeDir (New-TestHome)
    Assert-Denied $r 'PowerShell tool'
}

# --- H1-03 broad add ------------------------------------------------------------------------

Invoke-Case 'H1-03 git add -A with untracked .env -> denied (rule ids include H1-03)' {
    $repo = New-TestRepo 'r-addA' @{ '.env' = 'x'; 'a.txt' = 'a' }
    $r = Invoke-Hook 'git add -A' $repo
    Assert-Denied $r 'add -A'
    $ev = @(Read-Events $r.Home)
    Assert-True (@($ev[0].rule_ids) -contains 'H1-03') 'rule_ids has H1-03'
    Assert-True (@($ev[0].rule_ids) -contains 'H1-01') 'rule_ids has H1-01'
}

Invoke-Case 'H1-03 git add . with untracked .env -> denied' {
    $repo = New-TestRepo 'r-adddot' @{ '.env' = 'x'; 'a.txt' = 'a' }
    $r = Invoke-Hook 'git add .' $repo
    Assert-Denied $r 'add .'
}

Invoke-Case 'H1-03 .gitignore is respected: ignored .env is not added' {
    $repo = New-TestRepo 'r-ignore' @{ '.env' = 'x'; '.gitignore' = ".env`n"; 'a.txt' = 'a' }
    $r = Invoke-Hook 'git add .' $repo
    Assert-Passed $r 'ignored .env'
}

Invoke-Case 'H1-03 git add . inside a subfolder only looks at that subfolder' {
    $repo = New-TestRepo 'r-sub' @{ '.env' = 'x'; 'sub/b.txt' = 'b' }
    $r = Invoke-Hook 'git add .' (Join-Path $repo 'sub')
    Assert-Passed $r 'subfolder add'
}

Invoke-Case 'H1-03 git add -u does not look at untracked files' {
    $repo = New-TestRepo 'r-addu' @{ 'a.txt' = 'a' } -Commit
    Write-TestFile (Join-Path $repo '.env') 'x'
    $r = Invoke-Hook 'git add -u' $repo
    Assert-Passed $r 'add -u'
}

Invoke-Case 'H1-01 git add .env (explicit path) -> denied' {
    $repo = New-TestRepo 'r-addenv' @{ '.env' = 'x' }
    $r = Invoke-Hook 'git add .env' $repo
    Assert-Denied $r 'add .env'
}

Invoke-Case 'git add --dry-run is not checked' {
    $repo = New-TestRepo 'r-dry' @{ '.env' = 'x' }
    $r = Invoke-Hook 'git add -n .' $repo
    Assert-Passed $r 'dry run'
}

# --- H1-02 content --------------------------------------------------------------------------

Invoke-Case 'H1-02 secret pattern in a file: git add names the pattern and count, never the value' {
    $secret = New-FakeSecret 'github_token'
    $repo = New-TestRepo 'r-sec-add' @{ 'notes.txt' = ("token = " + $secret + "`n" + "again " + $secret + "`n") }
    $r = Invoke-Hook 'git add notes.txt' $repo
    Assert-Denied $r 'secret add'
    $reason = Get-Reason $r
    Assert-True ($reason.Contains('github_token')) 'reason names the pattern'
    Assert-True ($reason.Contains('x2')) 'reason has the count'
    Assert-True ($reason.Contains('notes.txt')) 'reason names the file'
    Assert-True (-not $r.Stdout.Contains($secretMarker)) 'value is not printed'
    $ev = @(Read-Events $r.Home)
    Assert-Equal 'H1-02' $ev[0].rule_id 'rule_id'
    Assert-Equal 2 ([int]$ev[0].count) 'count is the number of secret matches'
}

Invoke-Case 'H1-02 secret pattern in a staged diff: git commit denied, value not printed' {
    $secret = New-FakeSecret 'anthropic_key'
    $repo = New-TestRepo 'r-sec-commit' @{ 'cfg.txt' = ("k=" + $secret + "`n") } -Stage
    $r = Invoke-Hook 'git commit -m "add cfg"' $repo
    Assert-Denied $r 'secret commit'
    Assert-True ((Get-Reason $r).Contains('anthropic_key')) 'pattern name'
    Assert-True (-not $r.Stdout.Contains('Zq9Zq9')) 'value is not printed'
}

Invoke-Case 'H1-02 private key block is found in a staged file' {
    $repo = New-TestRepo 'r-sec-block' @{ 'k.txt' = ((New-FakeSecret 'private_key_block') + "`nabc`n") } -Stage
    $r = Invoke-Hook 'git commit -m x' $repo
    Assert-Denied $r 'key block'
    Assert-True ((Get-Reason $r).Contains('private_key_block')) 'pattern name'
}

Invoke-Case 'H1-02 git add -A scans the working tree (untracked file with a secret)' {
    $secret = New-FakeSecret 'github_token'
    $repo = New-TestRepo 'r-sec-addA' @{ 'x/y.txt' = ($secret + "`n"); 'ok.txt' = 'ok' }
    $r = Invoke-Hook 'git add -A' $repo
    Assert-Denied $r 'secret add -A'
    Assert-True ((Get-Reason $r).Contains('x/y.txt')) 'file name shown'
}

Invoke-Case 'H1-02 binary files are skipped' {
    $repo = New-TestRepo 'r-bin' @{}
    $bytes = New-Object byte[] 64
    $secretBytes = [System.Text.Encoding]::ASCII.GetBytes((New-FakeSecret 'github_token'))
    $all = New-Object byte[] (64 + $secretBytes.Length)
    [Array]::Copy($bytes, 0, $all, 0, 64)
    [Array]::Copy($secretBytes, 0, $all, 64, $secretBytes.Length)
    [System.IO.File]::WriteAllBytes((Join-Path $repo 'blob.bin'), $all)
    $r = Invoke-Hook 'git add blob.bin' $repo
    Assert-Passed $r 'binary file'
}

Invoke-Case 'H1-02 commit -a also checks tracked, unstaged changes (and plain commit does not)' {
    $repo = New-TestRepo 'r-commit-a' @{ 'n.txt' = 'clean' } -Commit
    Write-TestFile (Join-Path $repo 'n.txt') ("t=" + (New-FakeSecret 'github_token') + "`n")
    $r1 = Invoke-Hook 'git commit -a -m x' $repo
    Assert-Denied $r1 'commit -a'
    $r2 = Invoke-Hook 'git commit -am x' $repo
    Assert-Denied $r2 'commit -am'
    $r3 = Invoke-Hook 'git commit -m x' $repo
    Assert-Passed $r3 'plain commit with nothing staged'
}

# --- push -----------------------------------------------------------------------------------

Invoke-Case 'H1 push: a tracked .env -> denied' {
    $repo = New-TestRepo 'r-push-name' @{ '.env' = 'x'; 'a.txt' = 'a' } -Commit
    $r = Invoke-Hook 'git push origin main' $repo
    Assert-Denied $r 'push tracked .env'
    Assert-True ((Get-Reason $r).Contains('.env')) 'reason names the file'
}

Invoke-Case 'H1-02 push: a secret in a commit that is not on a remote -> denied' {
    $secret = New-FakeSecret 'github_token'
    $repo = New-TestRepo 'r-push-sec' @{ 'a.txt' = ("t=" + $secret + "`n") } -Commit
    $r = Invoke-Hook 'git push' $repo
    Assert-Denied $r 'push with secret in history'
    Assert-True ((Get-Reason $r).Contains('github_token')) 'pattern name'
    Assert-True (-not $r.Stdout.Contains($secretMarker)) 'value is not printed'
}

Invoke-Case 'H1 push: clean repository passes' {
    $repo = New-TestRepo 'r-push-clean' @{ 'a.txt' = 'a' } -Commit
    $r = Invoke-Hook 'git push' $repo
    Assert-Passed $r 'clean push'
}

# --- git -C, cd, chains, wrappers ------------------------------------------------------------

Invoke-Case 'git -C <dir> commit is checked against that directory, not cwd' {
    $repo = New-TestRepo 'r-dashC' @{ '.env' = 'x' } -Stage
    $elsewhere = New-TestFolder 'elsewhere'
    $r = Invoke-Hook ('git -C "' + $repo + '" commit -m x') $elsewhere
    Assert-Denied $r 'git -C'
}

Invoke-Case 'cd <dir> && git commit follows the cd' {
    $repo = New-TestRepo 'r-cd' @{ '.env' = 'x' } -Stage
    $elsewhere = New-TestFolder 'elsewhere2'
    $r = Invoke-Hook ('cd "' + $repo + '" && git commit -m x') $elsewhere
    Assert-Denied $r 'cd then commit'
}

Invoke-Case 'chain: git add . && git commit -m x is caught at the add segment' {
    $repo = New-TestRepo 'r-chain' @{ '.env' = 'x' }
    $r = Invoke-Hook 'git add . && git commit -m "x"' $repo
    Assert-Denied $r 'add chain'
}

Invoke-Case 'wrapper: bash -c "git add ." is looked into' {
    $repo = New-TestRepo 'r-wrap' @{ '.env' = 'x' }
    $r = Invoke-Hook 'bash -c "git add ."' $repo
    Assert-Denied $r 'bash -c'
}

Invoke-Case 'PowerShell style: Set-Location <dir>; git add . follows the location' {
    $repo = New-TestRepo 'r-setloc' @{ '.env' = 'x' }
    $elsewhere = New-TestFolder 'elsewhere3'
    $r = Invoke-Hook ('Set-Location -Path "' + $repo + '"; git add .') $elsewhere
    Assert-Denied $r 'Set-Location chain'
}

Invoke-Case 'folder names with spaces work (cwd and git -C)' {
    $repo = New-TestRepo 'r with space' @{ '.env' = 'x' } -Stage
    $r1 = Invoke-Hook 'git commit -m x' $repo
    Assert-Denied $r1 'cwd with spaces'
    $r2 = Invoke-Hook ('git -C "' + $repo + '" commit -m x') (New-TestFolder 'elsewhere4')
    Assert-Denied $r2 'git -C with spaces'
}

Invoke-Case 'multi-line commit message (heredoc style) with a clean index passes' {
    $repo = New-TestRepo 'r-heredoc' @{ 'README.md' = 'hello' } -Stage
    $cmd = "git commit -m `"`$(cat <<'EOF'`nsubject line`n`ngit add . is only mentioned in the body`nEOF`n)`""
    $r = Invoke-Hook $cmd $repo
    Assert-Passed $r 'heredoc message'
}

# --- control group: must pass ---------------------------------------------------------------

Invoke-Case 'control: clean commit passes, no output, no event row' {
    $repo = New-TestRepo 'r-clean' @{ 'README.md' = 'hello' } -Stage
    $r = Invoke-Hook 'git commit -m "clean"' $repo
    Assert-Passed $r 'clean commit'
    Assert-Equal '' $r.Stdout.Trim() 'stdout is empty'
    Assert-Equal 0 @(Read-Events $r.Home).Count 'no event rows'
}

Invoke-Case 'control: commit message containing a URL passes' {
    $repo = New-TestRepo 'r-url' @{ 'README.md' = 'hello' } -Stage
    $r = Invoke-Hook 'git commit -m "see https://outside.example/issue"' $repo
    Assert-Passed $r 'URL in message'
}

Invoke-Case 'control: git status / git log / non-git commands pass without starting git' {
    # A stand-in git.exe is put in front of PATH; it writes calls.txt whenever the guard starts it.
    $repo = New-TestRepo 'r-ctl' @{ '.env' = 'x' } -Stage
    $fake = New-FakeGitDir
    foreach ($c in @('git status', 'git log --oneline', 'echo hello', 'ls -la', 'Get-ChildItem', 'git diff --cached')) {
        $r = Invoke-Hook $c $repo '' (Get-FakeGitEnv $fake)
        Assert-Passed $r $c
        Assert-Equal '' $r.Stdout.Trim() ($c + ': stdout is empty')
        Assert-Equal 0 @(Read-Events $r.Home).Count ($c + ': no event rows (so no hook_error either)')
    }
    Assert-Equal 0 @(Get-FakeGitCalls $fake).Count 'git was never started for any control command'
}

Invoke-Case 'control: commit / add / push do start git (the stand-in git.exe is found first on PATH)' {
    $repo = New-TestRepo 'r-trace' @{ 'README.md' = 'hello' } -Stage
    foreach ($c in @('git commit -m x', 'git add .', 'git push')) {
        $fake = New-FakeGitDir
        $r = Invoke-Hook $c $repo '' (Get-FakeGitEnv $fake)
        Assert-Passed $r $c
        Assert-True (@(Get-FakeGitCalls $fake).Count -ge 1) ($c + ': git was started')
        Assert-Equal 0 @(Read-Events $r.Home).Count ($c + ': a git exit code 1 is not an error')
    }
}

Invoke-Case 'control: a folder that is not a git repository passes' {
    $plain = New-TestFolder 'plain'
    $r = Invoke-Hook 'git commit -m x' $plain
    Assert-Passed $r 'not a repository'
}

Invoke-Case 'subagent input (agent_id present) is handled and the id is never logged' {
    $repo = New-TestRepo 'r-agent' @{ '.env' = 'x' } -Stage
    $r = Invoke-Hook 'git commit -m x' $repo '' @{} 'sess-agent' 'agent-1234'
    Assert-Denied $r 'subagent call'
    $ev = @(Read-Events $r.Home)
    Assert-Equal 1 $ev.Count 'one event row'
    Assert-Equal 'general-purpose' $ev[0].agent_type 'agent_type is recorded'
    $line = @(Get-EventLines $r.Home)[0]
    Assert-True ($line.IndexOf('agent-1234', [StringComparison]::Ordinal) -lt 0) 'agent_id value is not in the row'
    Assert-True ($line.IndexOf('agent_id', [StringComparison]::Ordinal) -lt 0) 'agent_id key is not in the row'
}

# --- scan limits -> ask ------------------------------------------------------------------------

Invoke-Case 'limits: git add of a file over 1 MB (harmless text) -> ask + one hook_ask row (H1, H1-02)' {
    $repo = New-TestRepo 'r-big-add' @{ 'small.txt' = 'hello' }
    New-BigTextFile (Join-Path $repo 'big.txt') 1300000
    $r = Invoke-Hook 'git add big.txt' $repo
    Assert-True (-not $r.TimedOut) 'guard timed out'
    Assert-Equal 0 $r.Code 'exit code'
    Assert-Equal 'ask' (Get-Decision $r) 'decision'
    $reason = Get-Reason $r
    Assert-True ($reason.Contains('/plugin disable pcguard-oss')) 'reason names the escape hatch'
    Assert-True ($reason.Contains('commit_guard')) 'reason names the config key'
    Assert-True ($reason.Contains('H1-02')) 'reason names the rule'
    Assert-True (-not $reason.Contains('big.txt')) 'reason does not name the file'
    $ev = @(Read-Events $r.Home)
    Assert-Equal 1 $ev.Count 'one event row'
    Assert-Equal 'hook_ask' $ev[0].kind 'kind'
    Assert-Equal 'H1' $ev[0].hook 'hook'
    Assert-Equal 'H1-02' $ev[0].rule_id 'rule_id'
}

Invoke-Case 'limits: staged 5 MB text file + git commit -m x -> ask + one hook_ask row (H1, H1-02)' {
    $repo = New-TestRepo 'r-big-commit' @{ 'small.txt' = 'hello' }
    New-BigTextFile (Join-Path $repo 'big.txt') 5000000
    $g = Invoke-TestGit $repo @('add', 'big.txt')
    Assert-Equal 0 $g.Code 'test repo setup: git add'
    $r = Invoke-Hook 'git commit -m x' $repo
    Assert-True (-not $r.TimedOut) 'guard timed out'
    Assert-Equal 0 $r.Code 'exit code'
    Assert-Equal 'ask' (Get-Decision $r) 'decision'
    Assert-True ((Get-Reason $r).Contains('/plugin disable pcguard-oss')) 'reason names the escape hatch'
    $ev = @(Read-Events $r.Home)
    Assert-Equal 1 $ev.Count 'one event row'
    Assert-Equal 'hook_ask' $ev[0].kind 'kind'
    Assert-Equal 'H1' $ev[0].hook 'hook'
    Assert-Equal 'H1-02' $ev[0].rule_id 'rule_id'
}

Invoke-Case 'limits: more than 8 git requests in one call -> ask' {
    $repo = New-TestRepo 'r-many' @{ 'a.txt' = 'a' } -Stage
    $cmd = (1..9 | ForEach-Object { 'git commit -m x' }) -join ' ; '
    $r = Invoke-Hook $cmd $repo
    Assert-Equal 'ask' (Get-Decision $r) 'decision'
    $ev = @(Read-Events $r.Home)
    Assert-Equal 1 $ev.Count 'one event row'
    Assert-Equal 'hook_ask' $ev[0].kind 'kind'
}

Invoke-Case 'limits: a name finding in the same call wins (deny > ask)' {
    $repo = New-TestRepo 'r-big-deny' @{ '.env' = 'x' }
    New-BigTextFile (Join-Path $repo 'big.txt') 1300000
    $r = Invoke-Hook 'git add .' $repo
    Assert-Denied $r 'name finding plus limit'
    $ev = @(Read-Events $r.Home)
    Assert-Equal 1 $ev.Count 'one event row'
    Assert-Equal 'hook_block' $ev[0].kind 'kind'
    Assert-Equal 'H1-01' $ev[0].rule_id 'rule_id'
}

Invoke-Case 'limits: commit_guard=warn -> warning, call goes ahead, hook_warn row; off -> no check, no row' {
    $repo = New-TestRepo 'r-big-modes' @{ 'small.txt' = 'hello' }
    New-BigTextFile (Join-Path $repo 'big.txt') 1300000
    $h1 = New-TestHome
    Write-TestFile (Join-Path $h1 'config.json') '{"commit_guard":"warn"}'
    $r1 = Invoke-Hook 'git add big.txt' $repo $h1
    Assert-Passed $r1 'warn mode'
    Assert-True ((Get-SysMsg $r1).Contains('H1-02')) 'warning names the rule'
    Assert-True ((Get-SysMsg $r1).Contains('/plugin disable pcguard-oss')) 'warning has the escape hatch'
    $ev1 = @(Read-Events $h1 | Where-Object { $_.kind -like 'hook_*' })
    Assert-Equal 1 $ev1.Count 'one hook row in warn mode'
    Assert-Equal 'hook_warn' $ev1[0].kind 'kind in warn mode'
    $h2 = New-TestHome
    Write-TestFile (Join-Path $h2 'config.json') '{"commit_guard":"off"}'
    $fake = New-FakeGitDir
    $r2 = Invoke-Hook 'git add big.txt' $repo $h2 (Get-FakeGitEnv $fake)
    Assert-Passed $r2 'off mode'
    Assert-Equal 0 @(Read-Events $h2 | Where-Object { $_.kind -like 'hook_*' }).Count 'no hook rows in off mode'
    Assert-Equal 0 @(Get-FakeGitCalls $fake).Count 'git was not started in off mode'
}

Invoke-Case 'limits: a small clean file under every limit still passes with no output' {
    $repo = New-TestRepo 'r-small' @{ 'small.txt' = 'hello' }
    $r = Invoke-Hook 'git add small.txt' $repo
    Assert-Passed $r 'small file'
    Assert-Equal '' $r.Stdout.Trim() 'stdout is empty'
}

# --- T-H-LOG ---------------------------------------------------------------------------------

Invoke-Case 'T-H-LOG: events.jsonl holds only 12.5 fields and no names, paths, emails, URLs, secret pieces' {
    $rows = Assert-EventsClean @($emailLike, 'settings.local', '.env', 'id_rsa', '.pem', '.key', 'notes.txt', 'cfg.txt', 'blob', 'outside.example', $secretMarker, 'Zq9Zq9', 'README', 'elsewhere', 'with space', 'agent-1234', 'big.txt', 'small.txt')
    Assert-True ($rows -ge 10) 'enough rows were checked'
}

Complete-Tests
