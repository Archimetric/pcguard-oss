. "$PSScriptRoot\lib\testlib.ps1"
. "$PSScriptRoot\samples\hook\hookharness.ps1"

# t_hook_inst.ps1 - T-H4-INST (03-features 5.3 H4-03 / H4-04 / H4-05, 15.2): install command interception.
#   - per ecosystem (npm, pypi, composer) install variants x three name classes read from the rule lists at run time:
#     a name on rules\lists\packages-malicious.json = deny, a one-letter typo of a popular name that the engine
#     judges caution = ask, a popular name = pass
#   - nameless installs and local / URL / git installs = ask (H4-04), more than 20 names = ask, unreadable = ask,
#     non-install commands = pass, exec_guard warn / off
#   - equality: the same names through engine\check-package.ps1 -Json give the same outcome and rule ids
#   - events.jsonl: one H4 row per intercepted command, count = number of names, no name / version / path / URL
#   - network 0: the only package-check call passes -Online $false (static) and the online lookup is never reached
#     (a sandbox engine whose lookup leaves a marker file)
#   - engine missing or broken -> ask (never deny) + one hook_error HX-01 row
# Nothing is installed or run: the guard only reads the command text. Package names come from the lists at run
# time, so no package name is written in this file.

$script:Cwd = New-TestFolder 'cwd'
$script:FakeTemp = New-TestFolder 'ftemp'
$script:FakeProfile = New-TestFolder 'profile'
$script:Watch = New-TestFolder 'watch'
Write-TestFile (Join-Path $script:Watch 'setup.exe') 'test'
$script:CliHome = New-TestFolder 'clihome'
$script:Used = New-Object System.Collections.ArrayList
$script:MsgKo = (Read-Utf8Text (Join-Path $script:RepoRoot 'hooks\messages.json')) | ConvertFrom-Json

$script:NameRx = @{
    npm = '^(@[A-Za-z0-9._~-]+/)?[A-Za-z0-9._~-]+$'
    pypi = '^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$'
    composer = '^[A-Za-z0-9](?:[_.-]?[A-Za-z0-9]+)*/[A-Za-z0-9](?:(?:[_.]|-{1,2})?[A-Za-z0-9]+)*$'
}
# Text that every event row holds anyway: a name inside it could not be told apart from a leak, so it is not used.
$script:EventSkeleton = '{"ts":"kind":"hook_block hook_ask hook_warn hook_error mode_change selftest","hook":"H1 H3 H4 HX","tool_name":"Bash PowerShell","agent_type":null,"rule_id":"H4-01 H4-03 H4-04 HX-01","rule_ids":[],"verdict":null,"target_ext":null,"count":0,"mode":"block warn off","feedback_type":null,"selftest_result":"pass","engine_version":"0.0.0 unknown"}'

function Read-ListItems {
    param([string]$File)
    return @(((Read-Utf8Text (Join-Path $script:RepoRoot ('rules\lists\' + $File))) | ConvertFrom-Json).items)
}
$script:MalItems = Read-ListItems 'packages-malicious.json'
$script:PopItems = Read-ListItems 'packages-popular.json'

function Test-UsableName {
    param([string]$Eco, [string]$Name)
    if ($Name.Length -lt 5) { return $false }
    if ($Name -notmatch $script:NameRx[$Eco]) { return $false }
    return ($script:EventSkeleton.IndexOf($Name, [StringComparison]::OrdinalIgnoreCase) -lt 0)
}

function Get-AllNames {
    param([string]$Eco)
    $all = New-Object System.Collections.ArrayList
    foreach ($it in $script:MalItems) { if ($it.ecosystem -eq $Eco) { foreach ($e in @($it.entries)) { [void]$all.Add(([string]$e.name).ToLowerInvariant()) } } }
    foreach ($it in $script:PopItems) { if ($it.ecosystem -eq $Eco) { foreach ($n in @($it.names)) { [void]$all.Add(([string]$n).ToLowerInvariant()) } } }
    return ,$all
}

# A malicious-list entry: a name listed for every version when there is one, else a name with its listed version.
function Get-MalPick {
    param([string]$Eco, [bool]$Scoped = $false)
    $versioned = $null
    foreach ($it in $script:MalItems) {
        if ($it.ecosystem -ne $Eco) { continue }
        foreach ($e in @($it.entries)) {
            $n = [string]$e.name
            if ($Scoped -ne $n.StartsWith('@')) { continue }
            if (-not (Test-UsableName $Eco $n)) { continue }
            if ($null -eq $e.versions) { return @{ Name = $n; Version = '' } }
            if (($null -eq $versioned) -and (@($e.versions).Count -gt 0) -and ([string]@($e.versions)[0] -match '^[0-9]+(\.[0-9]+){0,3}$')) {
                $versioned = @{ Name = $n; Version = [string]@($e.versions)[0] }
            }
        }
    }
    if ($null -eq $versioned) { throw ('no usable malicious-list entry for ' + $Eco) }
    return $versioned
}

function Get-PopNames {
    param([string]$Eco)
    $out = New-Object System.Collections.ArrayList
    foreach ($it in $script:PopItems) {
        if ($it.ecosystem -ne $Eco) { continue }
        foreach ($n in @($it.names)) {
            $s = [string]$n
            if ($s.StartsWith('@')) { continue }
            if (Test-UsableName $Eco $s) { [void]$out.Add($s) }
        }
    }
    return ,$out
}

function Invoke-PkgCli {
    # engine\check-package.ps1 -Json with the CLI's own home (no config: the online lookup is off).
    param([string]$Eco, [string]$Name, [string]$Version = '', [string]$PluginRoot = $script:RepoRoot, [string]$HomeDir = $script:CliHome)
    $argList = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', (Join-Path $PluginRoot 'engine\check-package.ps1'), '-Ecosystem', $Eco, '-Name', $Name)
    if ($Version) { $argList += @('-Version', $Version) }
    $argList += '-Json'
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $script:PsExe
    $psi.Arguments = (($argList | ForEach-Object { Quote-WinArg $_ }) -join ' ')
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.StandardOutputEncoding = $script:Utf8NoBom
    $psi.StandardErrorEncoding = $script:Utf8NoBom
    $psi.EnvironmentVariables['PSModulePath'] = [Environment]::GetEnvironmentVariable('PSModulePath', 'Machine')
    $psi.EnvironmentVariables['PCGUARD_HOME'] = $HomeDir
    $p = [System.Diagnostics.Process]::Start($psi)
    $p.StandardInput.Close()
    $o = $p.StandardOutput.ReadToEndAsync()
    $e = $p.StandardError.ReadToEndAsync()
    if (-not $p.WaitForExit(60000)) { try { $p.Kill() } catch { }; throw 'check-package timed out' }
    [void]$o.Wait(5000)
    [void]$e.Wait(5000)
    return @{ Code = $p.ExitCode; Json = (ConvertFrom-Json -InputObject $o.Result) }
}

function Get-CliRuleIds {
    param($Json)
    return ,@(@($Json.findings) | ForEach-Object { [string]$_.rule_id } | Sort-Object -Unique)
}

# A one-letter typo of a popular name (last letter doubled) that the engine itself judges caution.
function Get-TypoPick {
    param([string]$Eco)
    $all = Get-AllNames $Eco
    $tries = 0
    foreach ($p in (Get-PopNames $Eco)) {
        $cand = $p + $p.Substring($p.Length - 1)
        if ($all.Contains($cand.ToLowerInvariant())) { continue }
        if (-not (Test-UsableName $Eco $cand)) { continue }
        $tries++
        if ($tries -gt 6) { break }
        $cli = Invoke-PkgCli $Eco $cand
        if (($cli.Code -eq 0) -and ([string]$cli.Json.verdict -eq 'caution')) { return $cand }
    }
    throw ('no typo candidate judged caution for ' + $Eco)
}

function Add-Used {
    param([string[]]$Values)
    foreach ($v in $Values) { if (-not [string]::IsNullOrEmpty($v)) { [void]$script:Used.Add($v) } }
}

# ---------------------------------------------------------------- names for this run

$P = @{}
$T = @{}
$M = @{}
foreach ($eco in @('npm', 'pypi', 'composer')) {
    $pop = Get-PopNames $eco
    $P[$eco] = [string]$pop[0]
    $M[$eco] = Get-MalPick $eco
    $T[$eco] = Get-TypoPick $eco
    Add-Used @($P[$eco], $T[$eco], $M[$eco].Name)
}
$MS = Get-MalPick 'npm' $true
Add-Used @($MS.Name)
$PypiPop20 = @((Get-PopNames 'pypi') | Select-Object -First 20)
Add-Used $PypiPop20
$hasTypesNode = $false
foreach ($it in $script:PopItems) { if (($it.ecosystem -eq 'npm') -and (@($it.names) -contains '@types/node')) { $hasTypesNode = $true } }

function Get-Spec {
    # npm: name[@version]; composer: name[:version]
    param($Pick, [string]$Sep)
    if ($Pick.Version) { return ($Pick.Name + $Sep + $Pick.Version) }
    return $Pick.Name
}
$Mn = Get-Spec $M['npm'] '@'
$Mp = $M['pypi'].Name
if ($M['pypi'].Version) { $Mp = $M['pypi'].Name + '==' + $M['pypi'].Version }
$Mc = Get-Spec $M['composer'] ':'
$MSn = Get-Spec $MS '@'
foreach ($k in @($M['npm'], $M['pypi'], $M['composer'], $MS)) { if ($k.Version -and ($k.Version.Length -ge 5)) { Add-Used @($k.Version) } }

# ---------------------------------------------------------------- helpers

function Invoke-I {
    param([string]$Command, [string]$Tool = 'Bash', [string]$HomeDir = '', [hashtable]$Extra = @{}, [string]$PluginRoot = '')
    if ([string]::IsNullOrEmpty($HomeDir)) { $HomeDir = New-TestHome }
    $envs = @{ TEMP = $script:FakeTemp; TMP = $script:FakeTemp; USERPROFILE = $script:FakeProfile }
    foreach ($k in $Extra.Keys) { $envs[$k] = $Extra[$k] }
    $json = New-HookJson -Command $Command -Cwd $script:Cwd -Tool $Tool
    if ($PluginRoot) { $r = Invoke-Guard -InputText $json -HomeDir $HomeDir -Env $envs -PluginRoot $PluginRoot }
    else { $r = Invoke-Guard -InputText $json -HomeDir $HomeDir -Env $envs }
    $r['Home'] = $HomeDir
    return $r
}

function Get-HookRows {
    param([string]$HomeDir, [string]$Hook)
    return ,@(Read-Events $HomeDir | Where-Object { ($_.kind -like 'hook_*') -and ($_.hook -eq $Hook) })
}

function Get-Fragment {
    # The longest fixed piece of a message template (the part between its {slots}), to find it in a reason.
    param([string]$Key)
    $t = [string]$script:MsgKo.$Key
    $pieces = @([regex]::Split($t, '\{[a-z]+\}') | Sort-Object -Property Length -Descending)
    return [string]$pieces[0]
}

function Assert-Inst {
    # $Expect: deny / ask / pass. $Count: expected count of the H4 row (-1 = not checked).
    param($R, [string]$Expect, [string]$Rule, [int]$Count, [string]$What)
    Assert-True (-not $R.TimedOut) ($What + ': guard timed out')
    Assert-Equal 0 $R.Code ($What + ': exit code')
    $rows = Get-HookRows $R.Home 'H4'
    if ($Expect -eq 'pass') {
        Assert-True ($null -eq (Get-Decision $R)) ($What + ': expected no decision')
        Assert-Equal 0 $rows.Count ($What + ': no H4 row')
        return
    }
    Assert-Equal $Expect (Get-Decision $R) ($What + ': decision')
    $reason = Get-Reason $R
    Assert-True ($reason.Contains($Rule)) ($What + ': reason names ' + $Rule)
    Assert-True ($reason.Contains('/plugin disable pcguard-oss')) ($What + ': escape hatch')
    Assert-True ($reason.Contains('exec_guard')) ($What + ': escape names exec_guard')
    if ($Rule -eq 'H4-03') { Assert-True ($reason.Contains('/pcguard-oss:check-package')) ($What + ': points to check-package') }
    Assert-Equal 1 $rows.Count ($What + ': one H4 row')
    $kind = 'hook_ask'
    if ($Expect -eq 'deny') { $kind = 'hook_block' }
    Assert-Equal $kind ([string]$rows[0].kind) ($What + ': kind')
    Assert-True (@($rows[0].rule_ids) -contains $Rule) ($What + ': rule_ids has ' + $Rule)
    if ($Count -ge 0) { Assert-Equal $Count ([int]$rows[0].count) ($What + ': count = number of names') }
}

# ---------------------------------------------------------------- T-H4-INST matrix

$matrix = @(
    # npm
    @{ N = 'npm install <malicious>'; C = ('npm install ' + $Mn); E = 'deny'; R = 'H4-03'; K = 1 },
    @{ N = 'npm i -D --save-exact <typo>'; C = ('npm i -D --save-exact ' + $T['npm']); E = 'ask'; R = 'H4-03'; K = 1 },
    @{ N = 'npm add <popular>@latest'; C = ('npm add ' + $P['npm'] + '@latest'); E = 'pass'; R = ''; K = 1 },
    @{ N = 'cmd /c npm i <malicious>'; C = ('cmd /c npm i ' + $Mn); E = 'deny'; R = 'H4-03'; K = 1 },
    @{ N = 'cmd /c npm i <popular>'; C = ('cmd /c npm i ' + $P['npm']); E = 'pass'; R = ''; K = 1 },
    @{ N = 'npm install <popular> <typo> --no-fund (two names)'; C = ('npm install ' + $P['npm'] + ' ' + $T['npm'] + ' --no-fund'); E = 'ask'; R = 'H4-03'; K = 2 },
    @{ N = 'npm i <popular> <malicious> <typo> (three names)'; C = ('npm i ' + $P['npm'] + ' ' + $Mn + ' ' + $T['npm']); E = 'deny'; R = 'H4-03'; K = 3 },
    @{ N = 'npm install <scoped malicious @a/b>'; C = ('npm install ' + $MSn); E = 'deny'; R = 'H4-03'; K = 1 },
    @{ N = 'npx --yes <malicious>'; C = ('npx --yes ' + $Mn); E = 'deny'; R = 'H4-03'; K = 1 },
    @{ N = 'npx -y <popular> --help'; C = ('npx -y ' + $P['npm'] + ' --help'); E = 'pass'; R = ''; K = 1 },
    @{ N = 'pnpm add -D <typo>'; C = ('pnpm add -D ' + $T['npm']); E = 'ask'; R = 'H4-03'; K = 1 },
    @{ N = 'yarn add <popular>'; C = ('yarn add ' + $P['npm']); E = 'pass'; R = ''; K = 1 },
    @{ N = 'yarn global add <malicious>'; C = ('yarn global add ' + $Mn); E = 'deny'; R = 'H4-03'; K = 1 },
    @{ N = 'bash -c "npm i <malicious>"'; C = ('bash -c "npm i ' + $Mn + '"'); E = 'deny'; R = 'H4-03'; K = 1 },
    @{ N = 'PowerShell npm.cmd install <typo>'; T = 'PowerShell'; C = ('npm.cmd install ' + $T['npm']); E = 'ask'; R = 'H4-03'; K = 1 },
    @{ N = 'PowerShell powershell -Command "npm i <malicious>"'; T = 'PowerShell'; C = ('powershell -NoProfile -Command "npm i ' + $Mn + '"'); E = 'deny'; R = 'H4-03'; K = 1 },
    # pypi
    @{ N = 'pip install <malicious>'; C = ('pip install ' + $Mp); E = 'deny'; R = 'H4-03'; K = 1 },
    @{ N = 'pip3 install -U --user <typo>==1.0.0'; C = ('pip3 install -U --user ' + $T['pypi'] + '==1.0.0'); E = 'ask'; R = 'H4-03'; K = 1 },
    @{ N = 'python -m pip install "<popular>>=1.0"'; C = ('python -m pip install "' + $P['pypi'] + '>=1.0"'); E = 'pass'; R = ''; K = 1 },
    @{ N = 'py -3 -m pip install "<popular>[extra]==2.0.0"'; C = ('py -3 -m pip install "' + $P['pypi'] + '[extra]==2.0.0"'); E = 'pass'; R = ''; K = 1 },
    @{ N = 'python3 -m pip install --target <dir> --no-deps <popular> <malicious>'; C = ('python3 -m pip install --target build/x --no-deps ' + $P['pypi'] + ' ' + $Mp); E = 'deny'; R = 'H4-03'; K = 2 },
    @{ N = 'cmd /c pip install <typo>'; C = ('cmd /c pip install ' + $T['pypi']); E = 'ask'; R = 'H4-03'; K = 1 },
    @{ N = 'pip install <popular> <typo> (two names)'; C = ('pip install ' + $P['pypi'] + ' ' + $T['pypi']); E = 'ask'; R = 'H4-03'; K = 2 },
    # composer
    @{ N = 'composer require <malicious>:<version>'; C = ('composer require ' + $Mc); E = 'deny'; R = 'H4-03'; K = 1 },
    @{ N = 'composer require --dev <malicious> <version> (separate constraint)'; C = ('composer require --dev ' + $M['composer'].Name + ' ' + $M['composer'].Version); E = 'deny'; R = 'H4-03'; K = 1 },
    @{ N = 'composer require --dev <typo>'; C = ('composer require --dev ' + $T['composer']); E = 'ask'; R = 'H4-03'; K = 1 },
    @{ N = 'composer require <popular>:^6.0'; C = ('composer require ' + $P['composer'] + ':^6.0'); E = 'pass'; R = ''; K = 1 },
    @{ N = 'php composer.phar require <popular>'; C = ('php composer.phar require ' + $P['composer']); E = 'pass'; R = ''; K = 1 },
    @{ N = 'composer global require <typo>'; C = ('composer global require ' + $T['composer']); E = 'ask'; R = 'H4-03'; K = 1 }
)
if ($hasTypesNode) {
    $matrix += @{ N = 'npm install @types/node@20.1.0 (popular scoped name)'; C = 'npm install @types/node@20.1.0'; E = 'pass'; R = ''; K = 1 }
}

foreach ($row in $matrix) {
    Invoke-Case ('T-H4-INST ' + $row.N + ' -> ' + $row.E) {
        $tool = 'Bash'
        if ($row.ContainsKey('T')) { $tool = $row.T }
        $r = Invoke-I $row.C $tool
        Assert-Inst $r $row.E $row.R $row.K $row.N
    }
}

Invoke-Case 'T-H4-INST decision text lists every name with its verdict and rule ids' {
    $r = Invoke-I ('npm i ' + $P['npm'] + ' ' + $Mn + ' ' + $T['npm'])
    $reason = Get-Reason $r
    foreach ($n in @($P['npm'], $M['npm'].Name, $T['npm'])) { Assert-True ($reason.Contains($n + ': ')) 'each name has its own verdict' }
    Assert-True ($reason.Contains([string]$script:MsgKo.h4_v_danger)) 'danger label'
    Assert-True ($reason.Contains([string]$script:MsgKo.h4_v_caution)) 'caution label'
    Assert-True ($reason.Contains([string]$script:MsgKo.h4_v_safe)) 'safe label'
    Assert-True ([regex]::IsMatch($reason, 'R-DEP-0[0-9] ')) 'rule id with its title'
}

# ---------------------------------------------------------------- equality with check-package (completion criterion 3)

$eqCases = @(
    @{ Eco = 'npm'; Name = $M['npm'].Name; Ver = $M['npm'].Version; C = ('npm install ' + $Mn) },
    @{ Eco = 'npm'; Name = $T['npm']; Ver = ''; C = ('npm install ' + $T['npm']) },
    @{ Eco = 'npm'; Name = $P['npm']; Ver = ''; C = ('npm install ' + $P['npm']) },
    @{ Eco = 'pypi'; Name = $M['pypi'].Name; Ver = $M['pypi'].Version; C = ('pip install ' + $Mp) },
    @{ Eco = 'pypi'; Name = $T['pypi']; Ver = ''; C = ('pip install ' + $T['pypi']) },
    @{ Eco = 'pypi'; Name = $P['pypi']; Ver = ''; C = ('pip install ' + $P['pypi']) },
    @{ Eco = 'composer'; Name = $M['composer'].Name; Ver = $M['composer'].Version; C = ('composer require ' + $Mc) },
    @{ Eco = 'composer'; Name = $T['composer']; Ver = ''; C = ('composer require ' + $T['composer']) },
    @{ Eco = 'composer'; Name = $P['composer']; Ver = ''; C = ('composer require ' + $P['composer']) }
)
$verdictMap = @{ danger = 'deny'; caution = 'ask'; unknown = 'ask'; safe = 'pass' }
foreach ($ec in $eqCases) {
    Invoke-Case ('equality: hook outcome and rule ids = check-package -Json (' + $ec.Eco + ', class ' + ($eqCases.IndexOf($ec) % 3) + ')') {
        $cli = Invoke-PkgCli $ec.Eco $ec.Name $ec.Ver
        Assert-Equal 0 $cli.Code 'check-package exit code'
        $expect = $verdictMap[[string]$cli.Json.verdict]
        Assert-True ($null -ne $expect) 'check-package verdict is one of the four'
        $r = Invoke-I $ec.C
        $got = Get-Decision $r
        if ($null -eq $got) { $got = 'pass' }
        Assert-Equal $expect $got 'hook decision maps from the check-package verdict'
        $cliIds = Get-CliRuleIds $cli.Json
        $reason = Get-Reason $r
        $hookIds = @([regex]::Matches($reason, 'R-[A-Z]+-[0-9]+') | ForEach-Object { $_.Value } | Sort-Object -Unique)
        Assert-Equal ($cliIds -join ',') ($hookIds -join ',') 'rule ids in the decision text = rule ids of check-package'
    }
}

# ---------------------------------------------------------------- H4-04

Invoke-Case 'H4-04: nameless installs -> ask, points to check-repo, count 0' {
    $cmds = @('npm install', 'npm i', 'npm ci', 'pnpm install', 'pnpm i', 'yarn', 'yarn install', 'pip install -r requirements.txt',
        'pip install -e .', 'pip install .', 'python -m pip install -r requirements-dev.txt', 'composer install', 'composer update', 'cmd /c npm ci')
    $frag = Get-Fragment 'h4_install_nameless'
    foreach ($c in $cmds) {
        $r = Invoke-I $c
        Assert-Inst $r 'ask' 'H4-04' 0 $c
        $reason = Get-Reason $r
        Assert-True ($reason.Contains('/pcguard-oss:check-repo')) ($c + ': suggests check-repo')
        Assert-True ($reason.Contains($frag)) ($c + ': nameless message')
    }
}

Invoke-Case 'H4-04: local file / URL / git / other index installs -> ask with the outside-the-registry message' {
    $cmds = @('pip install ./x.whl', 'npm install https://example.com/x.tgz', 'pip install git+https://example.com/r.git', 'npm i github:user/repo',
        'npm i user/repo', 'npm i x.tgz', 'npm i file:../x', 'pip install --index-url https://example.com/simple requests-x',
        ('pip install -i https://example.com/simple ' + $P['pypi']), 'pip install pkgx @ https://example.com/pkgx.zip',
        ('npm install --registry https://example.com/ ' + $P['npm']), 'pip install -e git+https://example.com/r.git#egg=r')
    Assert-Equal 12 $cmds.Count 'twelve commands'
    $frag = Get-Fragment 'h4_install_offreg'
    foreach ($c in $cmds) {
        $r = Invoke-I $c
        Assert-Inst $r 'ask' 'H4-04' -1 $c
        Assert-True ((Get-Reason $r).Contains($frag)) ($c + ': outside-the-registry message')
    }
}

Invoke-Case 'H4-04: more than 20 names -> ask without judging; exactly 20 popular names -> pass' {
    $names = @(1..21 | ForEach-Object { 'pcgtest-pkg-' + ('{0:D2}' -f $_) })
    Add-Used $names
    $r = Invoke-I ('npm i ' + ($names -join ' '))
    Assert-Inst $r 'ask' 'H4-04' 21 'npm i with 21 names'
    Assert-True ((Get-Reason $r).Contains('20')) 'message names the limit'
    Assert-True (-not (Get-Reason $r).Contains('R-DEP-')) 'nothing was judged'
    Assert-Equal 20 $PypiPop20.Count 'twenty popular names available'
    $r2 = Invoke-I ('pip install ' + ($PypiPop20 -join ' '))
    Assert-Inst $r2 'pass' '' 20 'pip install with 20 popular names'
}

Invoke-Case 'H4-04: install commands that cannot be read -> ask' {
    $cases = @(
        @{ T = 'PowerShell'; C = 'npm i $pkg' },
        @{ T = 'Bash'; C = 'pip install "$(cat names.txt)"' },
        @{ T = 'Bash'; C = 'cat list.txt | xargs npm i' },
        @{ T = 'Bash'; C = ('npm i "' + $P['npm']) },
        @{ T = 'Bash'; C = 'composer require %PKG%' }
    )
    $frag = Get-Fragment 'h4_install_unparsed'
    foreach ($c in $cases) {
        $r = Invoke-I $c.C $c.T
        Assert-Inst $r 'ask' 'H4-04' -1 $c.C
        Assert-True ((Get-Reason $r).Contains($frag)) ($c.C + ': cannot-read message')
    }
}

Invoke-Case 'non-install commands -> no decision, no H4 row' {
    $cmds = @('npm run build', 'npm test', ('npm view ' + $M['npm'].Name), 'npm ls', 'pip list', ('pip show ' + $M['pypi'].Name),
        ('pip download ' + $M['pypi'].Name), 'composer show', 'yarn test', 'python -m pytest', 'npx -c "echo hi"', 'pnpm run lint', 'npm --version')
    foreach ($c in $cmds) { Assert-Inst (Invoke-I $c) 'pass' '' 0 $c }
}

# ---------------------------------------------------------------- merge with H4-01, modes, L10N, fault path

Invoke-Case 'install + launch from the watch folder in one command -> one H4 row with H4-01 and H4-03 (deny)' {
    $h = New-TestHome
    Write-TestFile (Join-Path $h 'config.json') ('{"schema_version":"1","watch_dirs":[' + (ConvertTo-Json -InputObject ([string]$script:Watch) -Compress) + ']}')
    $r = Invoke-I ('npm i ' + $T['npm'] + '; Start-Process "' + $script:Watch + '\setup.exe"') 'PowerShell' $h
    Assert-Equal 'deny' (Get-Decision $r) 'decision'
    $rows = Get-HookRows $h 'H4'
    Assert-Equal 1 $rows.Count 'one H4 row'
    Assert-True ((@($rows[0].rule_ids) -contains 'H4-01') -and (@($rows[0].rule_ids) -contains 'H4-03')) 'both rule ids'
    Assert-Equal 'H4-01' ([string]$rows[0].rule_id) 'representative rule'
    Assert-Equal 2 ([int]$rows[0].count) 'count = launch target + name'
}

Invoke-Case 'exec_guard warn -> no decision, warning with H4-03, hook_warn row' {
    $h = New-TestHome
    Write-TestFile (Join-Path $h 'config.json') '{"schema_version":"1","exec_guard":"warn"}'
    $r = Invoke-I ('npm install ' + $Mn) 'Bash' $h
    Assert-True ($null -eq (Get-Decision $r)) 'no decision'
    $sys = Get-SysMsg $r
    Assert-True ($sys.Contains('H4-03')) 'warning names the rule'
    Assert-True ($sys.Contains('exec_guard')) 'warning names the key'
    $rows = Get-HookRows $h 'H4'
    Assert-Equal 1 $rows.Count 'one H4 row'
    Assert-Equal 'hook_warn' ([string]$rows[0].kind) 'kind'
    Assert-Equal 1 ([int]$rows[0].count) 'count'
}

Invoke-Case 'exec_guard off -> no decision, no H4 row' {
    $h = New-TestHome
    Write-TestFile (Join-Path $h 'config.json') '{"schema_version":"1","exec_guard":"off"}'
    $r = Invoke-I ('npm install ' + $Mn) 'Bash' $h
    Assert-True ($null -eq (Get-Decision $r)) 'no decision'
    $r2 = Invoke-I 'npm install' 'Bash' $h
    Assert-True ($null -eq (Get-Decision $r2)) 'no decision for a nameless install'
    Assert-Equal 0 (Get-HookRows $h 'H4').Count 'no H4 row'
}

Invoke-Case 'L10N: install texts follow PCGUARD_TEST_LANG (en: no Hangul, ko: Korean)' {
    $hangul = '[' + [char]0xAC00 + '-' + [char]0xD7A3 + [char]0x1100 + '-' + [char]0x11FF + [char]0x3130 + '-' + [char]0x318F + ']'
    foreach ($c in @(('npm i ' + $Mn + ' ' + $T['npm']), 'npm ci', 'pip install ./x.whl', 'npm i $pkg')) {
        $re = Invoke-I $c 'PowerShell' '' @{ PCGUARD_TEST_LANG = 'en' }
        Assert-True (-not [regex]::IsMatch((Get-Reason $re), $hangul)) ($c + ': English reason holds Hangul')
        Assert-True ((Get-Reason $re).Length -gt 0) ($c + ': English reason present')
        $rk = Invoke-I $c 'PowerShell' '' @{ PCGUARD_TEST_LANG = 'ko' }
        Assert-True ([regex]::IsMatch((Get-Reason $rk), $hangul)) ($c + ': Korean reason is not Korean')
    }
}

Invoke-Case 'HX-01 fault path: an install command is an H4 candidate (deny, exec_guard); npm run is not' {
    $r = Invoke-I ('npm install ' + $P['npm']) 'Bash' '' @{ PCGUARD_TEST_FAULT = 'throw' }
    Assert-Equal 'deny' (Get-Decision $r) 'install candidate denied'
    Assert-True ((Get-Reason $r).Contains('exec_guard')) 'names exec_guard'
    Assert-True ((Get-Reason $r).Contains('HX-01')) 'rule'
    $r2 = Invoke-I 'npm run build' 'Bash' '' @{ PCGUARD_TEST_FAULT = 'throw' }
    Assert-True ($null -eq (Get-Decision $r2)) 'non-install passes with a warning'
    Assert-True ((Get-SysMsg $r2).Contains('HX-01')) 'warning'
}

# ---------------------------------------------------------------- engine failures and network 0 (sandbox copies)

function New-EngineSandbox {
    # hooks, rules, engine and plugin.json copied to a new folder (nothing is removed from the source).
    $root = New-TestFolder 'plugin-eng'
    foreach ($d in @('hooks', 'rules', 'engine')) {
        Copy-Item -LiteralPath (Join-Path $script:RepoRoot $d) -Destination (Join-Path $root $d) -Recurse -Force
    }
    [void][System.IO.Directory]::CreateDirectory((Join-Path $root '.claude-plugin'))
    Copy-Item -LiteralPath (Join-Path $script:RepoRoot '.claude-plugin\plugin.json') -Destination (Join-Path $root '.claude-plugin') -Force
    return $root
}

function Assert-EngineFailAsk {
    param($R, [string]$What)
    Assert-Equal 'ask' (Get-Decision $R) ($What + ': ask, never deny for an internal failure')
    $reason = Get-Reason $R
    Assert-True ($reason.Contains('H4-03')) ($What + ': rule')
    Assert-True ($reason.Contains([string]$script:MsgKo.h4_v_unknown)) ($What + ': names are "cannot be judged"')
    Assert-True ($reason.Contains('HX-01')) ($What + ': says the check could not run')
    $rows = @(Read-Events $R.Home | Where-Object { $_.kind -like 'hook_*' })
    $h4 = @($rows | Where-Object { $_.hook -eq 'H4' })
    $hx = @($rows | Where-Object { ($_.hook -eq 'HX') -and ($_.kind -eq 'hook_error') -and ($_.rule_id -eq 'HX-01') })
    Assert-Equal 1 $h4.Count ($What + ': one H4 row')
    Assert-Equal 'hook_ask' ([string]$h4[0].kind) ($What + ': H4 row kind')
    Assert-Equal 1 $hx.Count ($What + ': one hook_error HX-01 row')
}

Invoke-Case 'engine missing -> every name cannot be judged -> ask + hook_error HX-01 (malicious name too, never deny)' {
    $plug = Copy-PluginSandbox
    $r = Invoke-I ('npm install ' + $Mn) 'Bash' '' @{} $plug
    Assert-EngineFailAsk $r 'engine missing'
}

Invoke-Case 'engine fails to load -> ask + hook_error HX-01' {
    $plug = New-EngineSandbox
    Write-TestFile (Join-Path $plug 'engine\repo\repo.ps1') ("throw 'broken engine for a test'" + "`n")
    $r = Invoke-I ('pip install ' + $Mp) 'Bash' '' @{} $plug
    Assert-EngineFailAsk $r 'engine broken'
    $r2 = Invoke-I 'echo hello' 'Bash' '' @{} $plug
    Assert-True ($null -eq (Get-Decision $r2)) 'a non-install command does not touch the engine'
    Assert-Equal 0 @(Read-Events $r2.Home).Count 'and logs nothing'
}

Invoke-Case 'network 0: online_lookup true in config never reaches the online lookup from the hook' {
    $plug = New-EngineSandbox
    $stub = @(
        '# test stub: leaves a marker when the online lookup is called',
        'function Invoke-PcgRepoOnlineLookup {',
        '    param($Packages, $TimeoutSec = 10)',
        '    [System.IO.File]::WriteAllText((Join-Path $PSScriptRoot ''online-called.txt''), ''called'')',
        '    return @{ SentCount = 0; Error = $null; Specs = @() }',
        '}'
    ) -join "`n"
    Write-TestFile (Join-Path $plug 'engine\repo\online.ps1') ($stub + "`n")
    $marker = Join-Path $plug 'engine\repo\online-called.txt'
    $h = New-TestHome
    Write-TestFile (Join-Path $h 'config.json') '{"schema_version":"1","online_lookup":true}'
    $r = Invoke-I ('npm install ' + $P['npm'] + ' ' + $T['npm']) 'Bash' $h @{} $plug
    Assert-Equal 'ask' (Get-Decision $r) 'the typo is still judged from the built-in list'
    Assert-True (-not [System.IO.File]::Exists($marker)) 'the hook never called the online lookup'
    # The stub is live: check-package itself, with the same config, does call it. (Its own home: a check_package
    # row carries a verdict, which the hook-row check at the end would not accept.)
    $ch = New-TestFolder 'clihome-online'
    Write-TestFile (Join-Path $ch 'config.json') '{"schema_version":"1","online_lookup":true}'
    $cli = Invoke-PkgCli 'npm' $P['npm'] '' $plug $ch
    Assert-Equal 0 $cli.Code 'check-package exit code'
    Assert-True ([System.IO.File]::Exists($marker)) 'the stub works (check-package with online_lookup true reaches it)'
}

Invoke-Case 'network 0 (static): one Invoke-PcgPackageCheck call with -Online $false, no online setting read, no network API' {
    $src = Read-Utf8Text (Join-Path $script:RepoRoot 'hooks\guard.ps1')
    $calls = @([regex]::Matches($src, '(?m)^[^#\r\n]*Invoke-PcgPackageCheck\s+-[^\r\n]*'))
    Assert-Equal 1 $calls.Count 'exactly one call of the package check'
    Assert-True ([regex]::IsMatch($calls[0].Value, '-Online\s+\$false\s*$')) 'it passes -Online $false'
    foreach ($bad in @('online_lookup', 'OnlineLookup', 'Invoke-PcgRepoOnline', '-Online\s+\$true', '-Online\s+\$null', 'Write-PcgEvent')) {
        Assert-True (-not [regex]::IsMatch($src, '(?i)' + $bad)) ('guard.ps1 has no ' + $bad)
    }
    foreach ($net in @('Net\.WebClient', 'WebRequest', 'Invoke-RestMethod', 'HttpClient', 'Net\.Sockets', 'TcpClient', 'System\.Net\.')) {
        Assert-True (-not [regex]::IsMatch($src, '(?i)' + $net)) ('no network API ' + $net)
    }
}

# ---------------------------------------------------------------- latency sample (completion criterion 2, full n=50 run is separate)

Invoke-Case 'latency (informational sample): named installs through the wired wrapper stay under the 10 s hook timeout' {
    $times = @()
    $cmds = @(('npm i ' + $P['npm']), ('pip install ' + $T['pypi']), ('composer require ' + $Mc), ('npm i ' + $P['npm'] + ' ' + $T['npm'] + ' ' + $Mn), ('pip install ' + ($PypiPop20 -join ' ')))
    foreach ($c in $cmds) {
        $r = Invoke-I $c
        Assert-Equal 0 $r.Code 'exit code'
        $times += $r.Ms
    }
    $s = @($times | Sort-Object)
    Write-Host ('INFO install sample n=' + $s.Count + ' min=' + $s[0] + 'ms median=' + $s[2] + 'ms max=' + $s[$s.Count - 1] + 'ms')
    Assert-True ($s[$s.Count - 1] -lt 10000) 'slowest call under the 10 second hook timeout'
}

# ---------------------------------------------------------------- events (completion criterion 4)

Invoke-Case 'H4-05: events.jsonl holds no package name, version, path or URL; H4 rows only' {
    $forbid = @($script:Used) + @('example.com', 'requirements', 'x.whl', 'x.tgz', 'github:', 'user/repo', 'file:', 'build/x', 'composer.phar',
        'names.txt', 'list.txt', '$pkg', '%PKG%', 'pkgx', 'setup.exe', '@latest', '20.1.0', '^6.0', '1.0.0', '2.0.0', '>=1.0')
    $rows = Assert-EventsClean $forbid
    Assert-True ($rows -ge 40) 'enough rows were checked'
    foreach ($h in $script:Homes) {
        foreach ($e in @(Read-Events $h | Where-Object { $_.kind -like 'hook_*' })) {
            Assert-True (@('H4', 'HX') -contains [string]$e.hook) 'only H4 rows (and HX-01 error rows) come from install commands'
            if ($e.hook -eq 'H4') {
                foreach ($id in @($e.rule_ids)) { Assert-True ([string]$id -match '^H4-0[1-4]$') 'H4 rows carry only H4 rule ids' }
                Assert-True ($null -ne $e.count) 'count is set'
            }
        }
    }
}

Complete-Tests
