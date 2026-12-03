# t_repo_package.ps1 - dependency half of engine\repo: names (R-DEP-01..04),
# manifest readers, sources (R-SRC-01..03) and the check-package CLI.
# engine\repo\CONTRACT.md 2, 3.1, 4, 5 / 03-features 5.5 RD-01 RE-01 RP-01.
#
# Unit cases dot-source engine\repo\repo.ps1 and replace the package lists
# with $script:PcgRepoListsOverride (fake names only). CLI cases start a child
# powershell.exe; they need the real list files and report "pending" while
# those files do not exist yet.
# Failure messages never echo stdout/stderr text.
# This file must stay pure ASCII.

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'lib\testlib.ps1')

$Root = Split-Path -Parent $PSScriptRoot
$CheckPackage = Join-Path (Join-Path $Root 'engine') 'check-package.ps1'
$ListsDir = Join-Path (Join-Path $Root 'rules') 'lists'
$PsExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$MachinePath = [Environment]::GetEnvironmentVariable('PSModulePath', 'Machine')

$TmpBase = $env:PCGUARD_TEST_TMP
if ([string]::IsNullOrEmpty($TmpBase)) {
    $TmpBase = Join-Path $env:TEMP ('pcguard-test-' + (Get-Date).ToString('yyyyMMdd-HHmmss') + '-' + [Guid]::NewGuid().ToString('N').Substring(0, 6))
}
$TestRoot = Join-Path $TmpBase 'repo-package'
New-Item -ItemType Directory -Force -Path $TestRoot | Out-Null
$global:CaseNo = 0

$RepoFields = @('schema_version', 'tool', 'engine_version', 'checked_at', 'verdict', 'findings', 'not_checked', 'truncated', 'ecosystems', 'deep', 'lite', 'auto_run', 'files_scanned', 'online_lookup', 'notes')
$FindingFields = @('rule_id', 'severity', 'title', 'evidence', 'why', 'learn_more', 'attack_ref', 'location', 'package')
$EventFields = @('ts', 'kind', 'hook', 'tool_name', 'agent_type', 'rule_id', 'rule_ids', 'verdict', 'target_ext', 'count', 'mode', 'feedback_type', 'selftest_result', 'engine_version')

$EngineLoaded = $false
try {
    . (Join-Path (Join-Path (Join-Path $Root 'engine') 'repo') 'repo.ps1')
    $EngineLoaded = $true
} catch { }

$ListsPresent = (Test-Path -LiteralPath (Join-Path $ListsDir 'packages-popular.json') -PathType Leaf) -and
                (Test-Path -LiteralPath (Join-Path $ListsDir 'packages-malicious.json') -PathType Leaf)
$KindAccepted = $false
if ($EngineLoaded) { $KindAccepted = ($PcgEventKinds -ccontains 'check_package') }

# ---------- fake lists ----------

function New-FakeLists {
    param([switch]$WithoutReactDom)
    $npm = @('react', 'react-dom', 'express', 'lodash', 'axios', 'chalk', 'commander', 'debug', 'typescript', 'jest')
    if ($WithoutReactDom) { $npm = @($npm | Where-Object { $_ -cne 'react-dom' }) }
    return @{
        Popular = @(
            [pscustomobject]@{ ecosystem = 'npm'; list_date = '2026-11-01'; names = $npm },
            [pscustomobject]@{ ecosystem = 'pypi'; list_date = '2026-11-01'; names = @('requests', 'numpy', 'pandas', 'django', 'flask', 'urllib3', 'setuptools', 'six', 'PyYAML', 'click', 'typing_extensions') },
            [pscustomobject]@{ ecosystem = 'composer'; list_date = '2026-11-01'; names = @('monolog/monolog', 'guzzlehttp/guzzle', 'symfony/console', 'laravel/framework', 'phpunit/phpunit', 'psr/log', 'nesbot/carbon', 'vlucas/phpdotenv') }
        )
        Malicious = @(
            [pscustomobject]@{ ecosystem = 'npm'; list_date = '2026-10-05'; source_name = 'test'; source_url = 'https://example.invalid/'; source_license = 'test'; entries = @(
                [pscustomobject]@{ name = 'pcg-fake-evil'; versions = $null; advisory = 'GHSA-test-0001'; url = 'https://example.invalid/1' },
                [pscustomobject]@{ name = 'pcg-fake-ver'; versions = @('1.2.3', '1.2.5'); advisory = 'GHSA-test-0002'; url = 'https://example.invalid/2' }) },
            [pscustomobject]@{ ecosystem = 'npm'; list_date = '2026-09-30'; source_name = 'test2'; source_url = 'https://example.invalid/'; source_license = 'test'; entries = @() },
            [pscustomobject]@{ ecosystem = 'pypi'; list_date = '2026-10-10'; source_name = 'test'; source_url = 'https://example.invalid/'; source_license = 'test'; entries = @(
                [pscustomobject]@{ name = 'Pcg_Fake.Evil'; versions = $null; advisory = 'PYSEC-test-1'; url = 'https://example.invalid/3' }) }
        )
    }
}

$script:PcgRepoListsOverride = New-FakeLists

function Get-Specs {
    param([string]$Eco, [string]$Name, $Version = $null)
    return @(Get-PcgRepoNameSpecs -Ecosystem $Eco -Name $Name -Version $Version -Location 'f:1')
}

function Get-RuleIds {
    param($Specs)
    $ids = @()
    foreach ($s in @($Specs)) { if ($null -ne $s) { $ids += [string]$s.RuleId } }
    return , $ids
}

function Assert-Lookalike {
    param([string]$Eco, [string]$Name, [string]$Popular, [string]$Method)
    $specs = Get-Specs $Eco $Name
    $ids = Get-RuleIds $specs
    Assert-True ($ids -ccontains 'R-DEP-02') ('R-DEP-02 expected for case ' + $Method)
    $norm = ConvertTo-PcgRepoPackageName -Ecosystem $Eco -Name $Name
    $look = Find-PcgRepoNameLookalike -Lists (Get-PcgRepoLists) -Ecosystem $Eco -Norm $norm
    Assert-Equal $Method ([string]$look.Method) 'lookalike method'
    $ev = [string](@($specs | Where-Object { $_.RuleId -ceq 'R-DEP-02' })[0].Evidence)
    Assert-True ($ev.IndexOf($Popular, [StringComparison]::Ordinal) -ge 0) 'evidence names the popular package'
}

function Assert-NoLookalike {
    param([string]$Eco, [string]$Name)
    $ids = Get-RuleIds (Get-Specs $Eco $Name)
    Assert-True ($ids -cnotcontains 'R-DEP-02') 'R-DEP-02 must not fire'
}

function Read-Manifest {
    param([string]$Rel, [string[]]$Lines)
    $kind = Get-PcgRepoManifestKind -RelPath $Rel
    Assert-True ($null -ne $kind) 'manifest kind not recognised'
    $m = Read-PcgRepoManifest -RelPath $Rel -Kind $kind.Kind -Text (($Lines -join "`n") + "`n")
    Assert-True ($null -ne $m) 'manifest could not be parsed'
    return $m
}

function Find-Dep {
    param($Manifest, [string]$Name)
    foreach ($d in @($Manifest.Deps)) { if ($d.Name -ceq $Name) { return $d } }
    throw ('dependency not found: ' + $Name)
}

function Assert-Dep {
    param($Manifest, [string]$Name, $Version, [int]$Line, $Resolved = $null)
    $d = Find-Dep $Manifest $Name
    Assert-Equal $Version $d.Version ('version of ' + $Name)
    Assert-Equal $Line ([int]$d.Line) ('line of ' + $Name)
    if ($null -ne $Resolved) { Assert-Equal $Resolved $d.Resolved ('resolved of ' + $Name) }
}

function Get-SourceKinds {
    param($Manifest)
    $o = @()
    foreach ($s in @($Manifest.Sources)) { $o += ([string]$s.Kind + ':' + [string]$s.Line) }
    return , $o
}

Invoke-Case 'engine: repo.ps1 loads the dependency half' {
    Assert-True $EngineLoaded 'engine\repo\repo.ps1 could not be loaded'
    foreach ($fn in @('Get-PcgRepoManifestKind', 'Read-PcgRepoManifest', 'Get-PcgRepoNameSpecs', 'Get-PcgRepoSourceSpecs', 'Invoke-PcgRepoOnlineLookup', 'Get-PcgRepoListDate', 'Invoke-PcgPackageCheck')) {
        Assert-True ($null -ne (Get-Command -Name $fn -CommandType Function -ErrorAction SilentlyContinue)) ('function missing: ' + $fn)
    }
}

# ---------- normalization ----------

Invoke-Case 'normalize: npm lower-case, PEP 503 for pypi, composer lower-case' {
    Assert-Equal 'react' (ConvertTo-PcgRepoPackageName -Ecosystem 'npm' -Name ' React ') 'npm'
    Assert-Equal '@scope/pkg' (ConvertTo-PcgRepoPackageName -Ecosystem 'npm' -Name '@Scope/Pkg') 'npm scoped'
    Assert-Equal 'foo-bar-baz' (ConvertTo-PcgRepoPackageName -Ecosystem 'pypi' -Name 'Foo__Bar.-baz') 'PEP 503 runs'
    Assert-Equal 'pyyaml' (ConvertTo-PcgRepoPackageName -Ecosystem 'pypi' -Name 'PyYAML') 'PEP 503 case'
    Assert-Equal 'zope-interface' (ConvertTo-PcgRepoPackageName -Ecosystem 'pypi' -Name 'zope.interface') 'PEP 503 dot'
    Assert-Equal 'monolog/monolog' (ConvertTo-PcgRepoPackageName -Ecosystem 'composer' -Name 'Monolog/Monolog') 'composer'
    Assert-Equal 'foo_bar' (ConvertTo-PcgRepoPackageName -Ecosystem 'npm' -Name 'Foo_Bar') 'npm keeps separators'
}

Invoke-Case 'edit distance: Damerau-Levenshtein with adjacent swap = 1' {
    Assert-Equal 1 (Get-PcgRepoEditDistance -A 'react' -B 'raect' -Limit 2) 'swap'
    Assert-Equal 1 (Get-PcgRepoEditDistance -A 'express' -B 'expres' -Limit 2) 'delete'
    Assert-Equal 2 (Get-PcgRepoEditDistance -A 'typescript' -B 'typscrpt' -Limit 2) 'two deletes'
    Assert-Equal 3 (Get-PcgRepoEditDistance -A 'lodash' -B 'xxxxxx' -Limit 2) 'cut at limit+1'
}

# ---------- R-DEP-02 positives ----------

Invoke-Case 'R-DEP-02: distance 1 (insert/delete/substitute)' {
    Assert-Lookalike 'npm' 'expres' 'express' 'distance'
    Assert-Lookalike 'npm' 'axioss' 'axios' 'distance'
    Assert-Lookalike 'pypi' 'request' 'requests' 'distance'
    Assert-Lookalike 'composer' 'monolog/monolg' 'monolog/monolog' 'distance'
}

Invoke-Case 'R-DEP-02: adjacent transposition counts as one edit' {
    Assert-Lookalike 'npm' 'raect' 'react' 'distance'
    Assert-Lookalike 'pypi' 'reqeusts' 'requests' 'distance'
}

Invoke-Case 'R-DEP-02: distance 2 only for names of 8+ characters' {
    Assert-Lookalike 'npm' 'typscrpt' 'typescript' 'distance'
    Assert-Lookalike 'pypi' 'setuptoo' 'setuptools' 'distance'
    Assert-NoLookalike 'npm' 'lodzzh'     # 6 characters, distance 2 -> not a lookalike
}

Invoke-Case 'R-DEP-02: separator swap' {
    Assert-Lookalike 'npm' 'lo-dash' 'lodash' 'separator'
    Assert-Lookalike 'npm' 'react_dom' 'react-dom' 'separator'
    Assert-Lookalike 'pypi' 'py_yaml' 'PyYAML' 'separator'
}

Invoke-Case 'R-DEP-02: digit substitution' {
    Assert-Lookalike 'npm' 'l0dash' 'lodash' 'digit'
    Assert-Lookalike 'npm' 'ch4lk' 'chalk' 'digit'
    Assert-Lookalike 'pypi' 'c1ick' 'click' 'digit'
    Assert-Lookalike 'pypi' 'p4nd4s' 'pandas' 'digit'
}

Invoke-Case 'R-DEP-02: language/ecosystem tag added' {
    Assert-Lookalike 'npm' 'node-axios' 'axios' 'affix'
    Assert-Lookalike 'npm' 'chalk-js' 'chalk' 'affix'
    Assert-Lookalike 'npm' 'chalkjs' 'chalk' 'affix'
    Assert-Lookalike 'pypi' 'python-requests' 'requests' 'affix'
    Assert-Lookalike 'pypi' 'flask-py' 'flask' 'affix'
    Assert-Lookalike 'composer' 'monolog/monolog-lib' 'monolog/monolog' 'affix'
}

Invoke-Case 'R-DEP-02: scoped npm name compared on the name part too (evidence says which side)' {
    Assert-Lookalike 'npm' '@fake-scope/react_dom' 'react-dom' 'separator'
    Assert-Lookalike 'npm' '@fake-scope/l0dash' 'lodash' 'digit'
    $norm = ConvertTo-PcgRepoPackageName -Ecosystem 'npm' -Name '@fake-scope/l0dash'
    $look = Find-PcgRepoNameLookalike -Lists (Get-PcgRepoLists) -Ecosystem 'npm' -Norm $norm
    Assert-Equal 'name' ([string]$look.Part) 'matched on the name part'
    Assert-Equal '@fake-scope/' ([string]$look.Scope) 'scope recorded'
    $ev = [string](@(Get-Specs 'npm' '@fake-scope/react_dom' | Where-Object { $_.RuleId -ceq 'R-DEP-02' })[0].Evidence)
    Assert-True ($ev.IndexOf('@fake-scope/', [StringComparison]::Ordinal) -ge 0) 'evidence names the removed scope'
    # unscoped names carry no side note
    $plain = Find-PcgRepoNameLookalike -Lists (Get-PcgRepoLists) -Ecosystem 'npm' -Norm 'l0dash'
    Assert-Equal $null $plain.Part 'unscoped name has no Part'
}

Invoke-Case 'R-DEP-02 negative: scope + popular name part, and ordinary scoped names' {
    foreach ($n in @('@types/react-dom', '@types/node', '@babel/core', '@Types/React-Dom', '@fake-scope/lodash')) { Assert-NoLookalike 'npm' $n }
    # '@' alone or an empty name part is not split
    foreach ($n in @('@/l0dash', '@fake-scope/')) { Assert-NoLookalike 'npm' $n }
}

# ---------- R-DEP-02 negatives ----------

Invoke-Case 'R-DEP-02 negative: popular names themselves (any spelling the ecosystem treats as equal)' {
    foreach ($n in @('react', 'React', 'react-dom', 'typescript', 'jest')) { Assert-NoLookalike 'npm' $n }
    foreach ($n in @('requests', 'PyYAML', 'pyyaml', 'PYYAML', 'urllib3', 'six')) { Assert-NoLookalike 'pypi' $n }
    # PEP 503 makes these the same project as the popular typing_extensions.
    foreach ($n in @('typing-extensions', 'Typing.Extensions', 'typing__extensions')) { Assert-NoLookalike 'pypi' $n }
    # ...while py-yaml is a different PyPI name than pyyaml, so it is a lookalike.
    Assert-Lookalike 'pypi' 'py-yaml' 'PyYAML' 'separator'
    foreach ($n in @('monolog/monolog', 'Psr/Log')) { Assert-NoLookalike 'composer' $n }
}

Invoke-Case 'R-DEP-02 negative: react-dom is not a lookalike of react even when not popular itself' {
    $script:PcgRepoListsOverride = New-FakeLists -WithoutReactDom
    try {
        Assert-NoLookalike 'npm' 'react-dom'
        Assert-NoLookalike 'npm' 'react-router'
        Assert-NoLookalike 'npm' 'react-native'
    } finally {
        $script:PcgRepoListsOverride = New-FakeLists
    }
}

Invoke-Case 'R-DEP-02 negative: short names (< 5) and unrelated names' {
    foreach ($n in @('reac', 'jst', 'ax', 'left-pad', 'zzzzzzzz', 'my-app', '@types/react', '@types/node', 'webpack')) { Assert-NoLookalike 'npm' $n }
    foreach ($n in @('sx', 'flak', 'scipy', 'matplotlib')) { Assert-NoLookalike 'pypi' $n }
    foreach ($n in @('acme/widgets', 'monolog/handler-pack')) { Assert-NoLookalike 'composer' $n }
}

# ---------- R-DEP-03 ----------

Invoke-Case 'R-DEP-03: non-ASCII letter (Cyrillic a) with its code point in the evidence' {
    $n = 're' + [char]0x0430 + 'ct'
    $specs = Get-Specs 'npm' $n
    $ids = Get-RuleIds $specs
    Assert-True ($ids -ccontains 'R-DEP-03') 'R-DEP-03 expected'
    Assert-True ($ids -cnotcontains 'R-DEP-02') 'a homoglyph name is not double-reported as R-DEP-02'
    $ev = [string](@($specs | Where-Object { $_.RuleId -ceq 'R-DEP-03' })[0].Evidence)
    Assert-True ($ev.Contains('U+0430')) 'evidence lists U+0430'
}

Invoke-Case 'R-DEP-03: bidi control and astral characters are reported as U+XXXX, never raw' {
    $n = 'a' + [char]0x202E + 'bc' + [char]0xD83D + [char]0xDE00
    $specs = Get-Specs 'pypi' $n
    $s = @($specs | Where-Object { $_.RuleId -ceq 'R-DEP-03' })
    Assert-Equal 1 $s.Count 'one R-DEP-03'
    Assert-True ($s[0].Evidence.Contains('U+202E')) 'U+202E listed'
    Assert-True ($s[0].Evidence.Contains('U+1F600')) 'astral code point combined'
    Assert-True ($s[0].Evidence.IndexOf([char]0x202E) -lt 0) 'raw bidi control in evidence'
    Assert-True ($s[0].Package.name.IndexOf([char]0x202E) -lt 0) 'raw bidi control in package.name'
}

# ---------- R-DEP-01 / R-DEP-04 ----------

Invoke-Case 'R-DEP-01: malicious name (all versions), normalized per ecosystem' {
    Assert-True ((Get-RuleIds (Get-Specs 'npm' 'pcg-fake-evil')) -ccontains 'R-DEP-01') 'npm'
    Assert-True ((Get-RuleIds (Get-Specs 'npm' 'PCG-Fake-Evil' '9.9.9')) -ccontains 'R-DEP-01') 'npm any version'
    Assert-True ((Get-RuleIds (Get-Specs 'pypi' 'pcg-fake-evil')) -ccontains 'R-DEP-01') 'pypi PEP 503'
    $s = @(Get-Specs 'npm' 'pcg-fake-evil' '1.0.0' | Where-Object { $_.RuleId -ceq 'R-DEP-01' })[0]
    Assert-True ($s.Evidence.Contains('GHSA-test-0001')) 'advisory id in evidence'
    Assert-Equal 'npm' $s.Package.ecosystem 'package.ecosystem'
    Assert-Equal '1.0.0' $s.Package.version 'package.version'
    Assert-Equal 'f:1' $s.Location 'location passed through'
}

Invoke-Case 'R-DEP-04: exact malicious version only' {
    Assert-True ((Get-RuleIds (Get-Specs 'npm' 'pcg-fake-ver' '1.2.3')) -ccontains 'R-DEP-04') '1.2.3'
    Assert-True ((Get-RuleIds (Get-Specs 'npm' 'pcg-fake-ver' '1.2.5')) -ccontains 'R-DEP-04') '1.2.5'
    Assert-Equal 0 (Get-Specs 'npm' 'pcg-fake-ver' '1.2.4').Count 'other version is clean'
    Assert-Equal 0 (Get-Specs 'npm' 'pcg-fake-ver' $null).Count 'no version -> no R-DEP-04'
    Assert-True ((Get-RuleIds (Get-Specs 'npm' 'pcg-fake-ver' '1.2.3')) -cnotcontains 'R-DEP-01') 'not R-DEP-01'
}

Invoke-Case 'list date: earliest malicious block date per ecosystem set' {
    Assert-Equal '2026-09-30' (Get-PcgRepoListDate -Ecosystems @('npm')) 'npm'
    Assert-Equal '2026-10-10' (Get-PcgRepoListDate -Ecosystems @('pypi')) 'pypi'
    Assert-Equal '2026-09-30' (Get-PcgRepoListDate -Ecosystems @('pypi', 'npm')) 'both'
    Assert-Equal $null (Get-PcgRepoListDate -Ecosystems @('composer')) 'none'
}

Invoke-Case 'real list files: fixed popular set present, malicious entries judged (pending until the lists exist)' {
    if (-not $ListsPresent) { Write-Host '  pending: rules\lists\packages-*.json not written yet'; return }
    $saved = $script:PcgRepoListsOverride
    $script:PcgRepoListsOverride = $null
    try {
        $fixed = @{
            npm = @('react', 'react-dom', 'express', 'lodash', 'axios', 'chalk', 'commander', 'debug', 'typescript', 'jest')
            pypi = @('requests', 'numpy', 'pandas', 'django', 'flask', 'urllib3', 'setuptools', 'six', 'pyyaml', 'click')
            composer = @('monolog/monolog', 'guzzlehttp/guzzle', 'symfony/console', 'laravel/framework', 'phpunit/phpunit', 'psr/log', 'nesbot/carbon', 'vlucas/phpdotenv')
        }
        $lists = Get-PcgRepoLists
        foreach ($eco in @('npm', 'pypi', 'composer')) {
            foreach ($n in $fixed[$eco]) {
                Assert-True ($lists.Popular[$eco].ContainsKey($n)) ('fixed popular name missing in ' + $eco)
                Assert-Equal 0 @(Get-Specs $eco $n | Where-Object { ($_.RuleId -ceq 'R-DEP-02') -or ($_.RuleId -ceq 'R-DEP-01') }).Count 'popular name flagged'
            }
        }
        foreach ($n in @('@types/react-dom', '@types/node', '@babel/core')) {
            Assert-Equal 0 @(Get-Specs 'npm' $n | Where-Object { $_.RuleId -ceq 'R-DEP-02' }).Count 'scoped name flagged with the real list'
        }
        Assert-True ((Get-RuleIds (Get-Specs 'npm' '@fake-scope/react_dom')) -ccontains 'R-DEP-02') 'scoped lookalike with the real list'
        $sawAll = $false
        foreach ($eco in @('npm', 'pypi', 'composer')) {
            foreach ($k in @($lists.Malicious[$eco].Keys)) {
                $rec = $lists.Malicious[$eco][$k]
                if ($rec.All) {
                    Assert-True ((Get-RuleIds (Get-Specs $eco $k)) -ccontains 'R-DEP-01') 'malicious list entry not judged R-DEP-01'
                    $sawAll = $true
                    break
                }
            }
        }
        Assert-True $sawAll 'no all-versions malicious entry in the list'
        Assert-True ($null -ne (Get-PcgRepoListDate -Ecosystems @('npm'))) 'npm list date'
    } finally {
        $script:PcgRepoListsOverride = $saved
    }
}

# ---------- manifest kinds ----------

Invoke-Case 'manifest kind: file names and installed-name paths' {
    $cases = @(
        @('package.json', 'npm', 'package.json'), @('a/b/package-lock.json', 'npm', 'package-lock.json'),
        @('npm-shrinkwrap.json', 'npm', 'package-lock.json'), @('yarn.lock', 'npm', 'yarn.lock'),
        @('pnpm-lock.yaml', 'npm', 'pnpm-lock.yaml'), @('.npmrc', 'npm', 'npmrc'),
        @('requirements.txt', 'pypi', 'requirements'), @('requirements-dev.txt', 'pypi', 'requirements'),
        @('requirements/base.txt', 'pypi', 'requirements'), @('pyproject.toml', 'pypi', 'pyproject'),
        @('setup.py', 'pypi', 'setup.py'), @('sub/Setup.cfg', 'pypi', 'setup.cfg'),
        @('Pipfile', 'pypi', 'Pipfile'), @('Pipfile.lock', 'pypi', 'Pipfile.lock'), @('poetry.lock', 'pypi', 'poetry.lock'),
        @('pip.conf', 'pypi', 'pipconf'), @('pip.ini', 'pypi', 'pipconf'),
        @('composer.json', 'composer', 'composer.json'), @('composer.lock', 'composer', 'composer.lock'),
        @('node_modules/left/package.json', 'npm', 'installed-name'), @('node_modules/@s/left/package.json', 'npm', 'installed-name'),
        @('node_modules/a/node_modules/b/package.json', 'npm', 'installed-name'),
        @('vendor/composer/installed.json', 'composer', 'installed-name'),
        @('.venv/Lib/site-packages/foo-1.0.dist-info/METADATA', 'pypi', 'installed-name')
    )
    foreach ($c in $cases) {
        $k = Get-PcgRepoManifestKind -RelPath $c[0]
        Assert-True ($null -ne $k) ('kind expected for case ' + $c[2])
        Assert-Equal $c[1] $k.Ecosystem ('ecosystem for ' + $c[2])
        Assert-Equal $c[2] $k.Kind ('kind for ' + $c[2])
    }
    foreach ($none in @('README.md', 'notes.txt', 'node_modules/a/lib/package.json', 'vendor/acme/lib/composer.json', 'src/main.js', '.venv/Lib/site-packages/x/setup.py', 'node_modules/a/setup.py')) {
        Assert-Equal $null (Get-PcgRepoManifestKind -RelPath $none) 'no kind expected'
    }
}

# ---------- readers ----------

Invoke-Case 'package.json: four dependency sections, exact versions, alias, git/file specs, workspace skipped' {
    $m = Read-Manifest 'package.json' @(
        '{',
        '  "name": "demo",',
        '  "dependencies": {',
        '    "react": "^18.2.0",',
        '    "lodash": "4.17.21",',
        '    "alias-x": "npm:pcg-real@1.0.0",',
        '    "gitdep": "git+https://git.example.test/x.git"',
        '  },',
        '  "devDependencies": { "jest": "=29.0.0" },',
        '  "optionalDependencies": {',
        '    "localdep": "file:../local"',
        '  },',
        '  "peerDependencies": {',
        '    "ws": "workspace:*",',
        '    "short": "user/repo#main"',
        '  }',
        '}')
    Assert-Equal 'npm' $m.Ecosystem 'ecosystem'
    Assert-Dep $m 'react' $null 4
    Assert-Dep $m 'lodash' '4.17.21' 5
    Assert-Dep $m 'pcg-real' '1.0.0' 6
    Assert-Dep $m 'jest' '29.0.0' 9
    Assert-Dep $m 'gitdep' $null 7 'git+https://git.example.test/x.git'
    Assert-Dep $m 'localdep' $null 11
    $names = @($m.Deps | ForEach-Object { $_.Name })
    Assert-True ($names -cnotcontains 'ws') 'workspace dependency skipped'
    Assert-True ($names -cnotcontains 'name') 'top-level keys are not dependencies'
    Assert-Equal 'spec:7,spec:11,spec:15' ((Get-SourceKinds $m) -join ',') 'sources'
}

Invoke-Case 'package-lock.json v3: packages keys, scoped and nested, resolved lines, link skipped' {
    $m = Read-Manifest 'package-lock.json' @(
        '{',
        '  "lockfileVersion": 3,',
        '  "packages": {',
        '    "": { "name": "demo", "version": "1.0.0" },',
        '    "node_modules/left": {',
        '      "version": "1.2.3",',
        '      "resolved": "https://registry.npmjs.org/left/-/left-1.2.3.tgz"',
        '    },',
        '    "node_modules/@s/right": {',
        '      "version": "2.0.0",',
        '      "resolved": "https://npm.private.example.test/@s/right/-/right-2.0.0.tgz"',
        '    },',
        '    "node_modules/left/node_modules/inner": { "version": "0.1.0" },',
        '    "node_modules/linked": { "resolved": "packages/linked", "link": true }',
        '  }',
        '}')
    Assert-Dep $m 'left' '1.2.3' 5 'https://registry.npmjs.org/left/-/left-1.2.3.tgz'
    Assert-Dep $m '@s/right' '2.0.0' 9
    Assert-Dep $m 'inner' '0.1.0' 13
    $names = @($m.Deps | ForEach-Object { $_.Name })
    Assert-True ($names -cnotcontains 'linked') 'link entry skipped'
    Assert-True ($names -cnotcontains 'demo') 'root entry skipped'
    Assert-Equal 'resolved:7,resolved:11' ((Get-SourceKinds $m) -join ',') 'sources'
}

Invoke-Case 'package-lock.json v1: nested dependencies, git source kept from "version"' {
    $m = Read-Manifest 'package-lock.json' @(
        '{',
        '  "lockfileVersion": 1,',
        '  "dependencies": {',
        '    "outer": {',
        '      "version": "1.0.0",',
        '      "resolved": "https://registry.npmjs.org/outer/-/outer-1.0.0.tgz",',
        '      "dependencies": {',
        '        "deep": { "version": "3.1.4" }',
        '      }',
        '    },',
        '    "fromgit": { "version": "git+https://git.example.test/a.git#abc" }',
        '  }',
        '}')
    Assert-Dep $m 'outer' '1.0.0' 4
    Assert-Dep $m 'deep' '3.1.4' 8
    Assert-Dep $m 'fromgit' $null 11 'git+https://git.example.test/a.git#abc'
}

Invoke-Case 'yarn.lock v1 and berry: header names, version, resolved/resolution' {
    $v1 = Read-Manifest 'yarn.lock' @(
        '# yarn lockfile v1',
        '',
        '"@babel/code@^7.0.0", "@babel/code@^7.1.0":',
        '  version "7.12.13"',
        '  resolved "https://registry.yarnpkg.com/@babel/code/-/code-7.12.13.tgz#abc"',
        '  dependencies:',
        '    version "9.9.9"',
        '',
        'left-pad@^1.0.0:',
        '  version "1.3.0"',
        '  resolved "https://other.example.test/left-pad-1.3.0.tgz"')
    Assert-Dep $v1 '@babel/code' '7.12.13' 3 'https://registry.yarnpkg.com/@babel/code/-/code-7.12.13.tgz#abc'
    Assert-Dep $v1 'left-pad' '1.3.0' 9
    Assert-Equal 'resolved:5,resolved:11' ((Get-SourceKinds $v1) -join ',') 'v1 sources'

    $berry = Read-Manifest 'yarn.lock' @(
        '__metadata:',
        '  version: 6',
        '',
        '"lodash@npm:^4.17.21":',
        '  version: 4.17.21',
        '  resolution: "lodash@npm:4.17.21"',
        '',
        '"gitpkg@https://git.example.test/g.git#commit=abc":',
        '  version: 0.0.1',
        '  resolution: "gitpkg@https://git.example.test/g.git#commit=abc"',
        '',
        '"demo@workspace:.":',
        '  version: 0.0.0-use.local',
        '  resolution: "demo@workspace:."')
    Assert-Dep $berry 'lodash' '4.17.21' 4
    Assert-Dep $berry 'gitpkg' '0.0.1' 8 'https://git.example.test/g.git#commit=abc'
    $names = @($berry.Deps | ForEach-Object { $_.Name })
    Assert-True ($names -cnotcontains 'demo') 'workspace skipped'
    Assert-True ($names -cnotcontains '__metadata') 'metadata skipped'
    Assert-Equal 'resolved:10' ((Get-SourceKinds $berry) -join ',') 'berry sources'
}

Invoke-Case 'pnpm-lock.yaml: v5, v6 and v9 keys, tarball and git resolutions' {
    $m = Read-Manifest 'pnpm-lock.yaml' @(
        'lockfileVersion: 5.4',
        'importers:',
        '  .:',
        '    dependencies:',
        '      notapkg: 1.0.0',
        'packages:',
        '  /left/1.2.3:',
        '    resolution: {integrity: sha512-AAA}',
        '  /@s/right/2.0.0_peer@1.0.0:',
        '    resolution: {integrity: sha512-BBB, tarball: https://npm.private.example.test/right-2.0.0.tgz}',
        '  /six@6.0.0(react@18.0.0):',
        '    resolution:',
        '      tarball: https://registry.npmjs.org/six/-/six-6.0.0.tgz',
        "  '@s/seven@7.0.0':",
        '    resolution: {commit: abc, repo: https://git.example.test/seven.git, type: git}',
        '  nine@9.0.0:',
        '    resolution: {integrity: sha512-CCC}')
    Assert-Dep $m 'left' '1.2.3' 7
    Assert-Dep $m '@s/right' '2.0.0' 9 'https://npm.private.example.test/right-2.0.0.tgz'
    Assert-Dep $m 'six' '6.0.0' 11
    Assert-Dep $m '@s/seven' '7.0.0' 14
    Assert-Dep $m 'nine' '9.0.0' 16
    $names = @($m.Deps | ForEach-Object { $_.Name })
    Assert-True ($names -cnotcontains 'notapkg') 'importers are not packages'
    Assert-Equal 'resolved:10,resolved:13,git:15' ((Get-SourceKinds $m) -join ',') 'sources'
}

Invoke-Case 'requirements.txt: pins, index options, VCS/URL lines, editable, comments, continuation' {
    $m = Read-Manifest 'requirements.txt' @(
        '# comment line',
        'requests==2.31.0  # pinned',
        'Django>=4.0,<5',
        '-i https://pypi.private.example.test/simple',
        '--extra-index-url=https://extra.example.test/simple',
        'git+https://git.example.test/pkg.git#egg=gitpkg',
        '-e .',
        '-e git+https://git.example.test/ed.git#egg=editpkg',
        'direct @ https://files.example.test/direct-1.0.tar.gz',
        'numpy[extra]==1.26.0; python_version >= "3.9" \',
        '    --hash=sha256:abc',
        'six===1.16.0',
        'wild==1.*',
        '-r other.txt')
    Assert-Dep $m 'requests' '2.31.0' 2
    Assert-Dep $m 'Django' $null 3
    Assert-Dep $m 'gitpkg' $null 6 'git+https://git.example.test/pkg.git#egg=gitpkg'
    Assert-Dep $m 'editpkg' $null 8
    Assert-Dep $m 'direct' $null 9 'https://files.example.test/direct-1.0.tar.gz'
    Assert-Dep $m 'numpy' '1.26.0' 10
    Assert-Dep $m 'six' '1.16.0' 12
    Assert-Dep $m 'wild' $null 13
    Assert-Equal 'registry:4,registry:5,spec:6,spec:8,spec:9' ((Get-SourceKinds $m) -join ',') 'sources'
    $names = @($m.Deps | ForEach-Object { $_.Name })
    Assert-True ($names -cnotcontains '.') 'local editable is not a package'
}

Invoke-Case 'pyproject.toml: [project] array, optional deps, build requires, poetry tables, sources' {
    $m = Read-Manifest 'pyproject.toml' @(
        '[build-system]',
        'requires = ["setuptools>=61", "wheel"]',
        '',
        '[project]',
        'name = "demo"',
        'dependencies = [',
        '    "requests==2.31.0",   # pinned',
        "    'click>=8',",
        '    "viaurl @ git+https://git.example.test/v.git",',
        ']',
        '',
        '[project.optional-dependencies]',
        'dev = ["pytest==8.0.0"]',
        '',
        '[tool.poetry.dependencies]',
        'python = "^3.10"',
        'flask = "2.3.2"',
        'gitp = { git = "https://git.example.test/gp.git", rev = "abc" }',
        '',
        '[tool.poetry.group.dev.dependencies]',
        'black = "^24.0"',
        '',
        '[tool.poetry.dependencies.subtab]',
        'version = "1.0.0"',
        '',
        '[[tool.poetry.source]]',
        'name = "private"',
        'url = "https://pypi.private.example.test/simple"')
    Assert-Dep $m 'setuptools' $null 2
    Assert-Dep $m 'wheel' $null 2
    Assert-Dep $m 'requests' '2.31.0' 7
    Assert-Dep $m 'click' $null 8
    Assert-Dep $m 'viaurl' $null 9 'git+https://git.example.test/v.git'
    Assert-Dep $m 'pytest' '8.0.0' 13
    Assert-Dep $m 'flask' '2.3.2' 17
    Assert-Dep $m 'gitp' $null 18 'git+https://git.example.test/gp.git'
    Assert-Dep $m 'black' $null 21
    Assert-Dep $m 'subtab' '1.0.0' 23
    $names = @($m.Deps | ForEach-Object { $_.Name })
    Assert-True ($names -cnotcontains 'python') 'python is not a package'
    Assert-True ($names -cnotcontains 'demo') 'project name is not a dependency'
    Assert-Equal 'spec:9,spec:18,registry:28' ((Get-SourceKinds $m) -join ',') 'sources'
}

# ---------- setup.py / setup.cfg (RD-01) ----------

function Get-SetupSpecs {
    # What the engine does with one dependency: name judgement at <file>:<line>.
    param($Dep, [string]$Rel)
    return @(Get-PcgRepoNameSpecs -Ecosystem 'pypi' -Name $Dep.Name -Version $Dep.Version -Location ($Rel + ':' + $Dep.Line))
}

Invoke-Case 'setup.py: one-line install_requires with a look-alike name -> R-DEP-02 at setup.py:<line>' {
    $m = Read-Manifest 'setup.py' @(
        'from setuptools import setup',
        '',
        'setup(name="demo", version="1.0", install_requires=["reqeusts>=2.0"])')
    Assert-Equal 'pypi' $m.Ecosystem 'ecosystem'
    Assert-Equal 1 @($m.Deps).Count 'one dependency'
    Assert-Dep $m 'reqeusts' $null 3
    $specs = Get-SetupSpecs (Find-Dep $m 'reqeusts') 'setup.py'
    $s = @($specs | Where-Object { $_.RuleId -ceq 'R-DEP-02' })
    Assert-Equal 1 $s.Count 'R-DEP-02 expected'
    Assert-Equal 'setup.py:3' $s[0].Location 'location'
    Assert-True ($s[0].Evidence.IndexOf('requests', [StringComparison]::Ordinal) -ge 0) 'evidence names the popular package'
}

Invoke-Case 'setup.py: several lines, tuple, extras_require dict, comments, name@url, quoted dict key' {
    $m = Read-Manifest 'setup.py' @(
        'from setuptools import setup',
        '',
        'setup(',
        '    name="demo",',
        '    install_requires=[',
        '        "requests>=2.0",   # pinned later',
        '        "reqeusts==2.0.0",',
        '        # "commented-out-xx",',
        '        ''numpy>=1.26; python_version>="3.9"'',',
        '        "viaurl @ git+https://git.example.test/v.git",',
        '    ],',
        '    setup_requires=("setuptools_scm",),',
        '    extras_require={',
        '        "dev": ["pytest==8.0.0", "py_yaml"],',
        '        "docs": "sphinx>=7",',
        '        "all": [',
        '            "flask-py",',
        '        ],',
        '    },',
        ')')
    Assert-Dep $m 'requests' $null 6
    Assert-Dep $m 'reqeusts' '2.0.0' 7
    Assert-Dep $m 'numpy' $null 9
    Assert-Dep $m 'viaurl' $null 10 'git+https://git.example.test/v.git'
    Assert-Dep $m 'setuptools_scm' $null 12
    Assert-Dep $m 'pytest' '8.0.0' 14
    Assert-Dep $m 'py_yaml' $null 14
    Assert-Dep $m 'sphinx' $null 15
    Assert-Dep $m 'flask-py' $null 17
    $names = @($m.Deps | ForEach-Object { $_.Name })
    foreach ($bad in @('demo', 'dev', 'docs', 'all', 'commented-out-xx', 'name')) { Assert-True ($names -cnotcontains $bad) ('not a dependency: ' + $bad) }
    Assert-Equal 'spec:10' ((Get-SourceKinds $m) -join ',') 'sources'
    # same judgement as the other manifests: each name through the PyPI list
    $flagged = @()
    foreach ($d in @($m.Deps)) { if ((Get-RuleIds (Get-SetupSpecs $d 'setup.py')) -ccontains 'R-DEP-02') { $flagged += $d.Name } }
    Assert-Equal 'flask-py,py_yaml,reqeusts' ((@($flagged) | Sort-Object) -join ',') 'look-alike names found'
}

Invoke-Case 'setup.py: dict-style keyword, CRLF and CR line ends, triple-quoted string, keyword in a string or comment ignored' {
    $a = Read-Manifest 'setup.py' @('setup(**{"install_requires": ["reqeusts"], ''setup_requires'': [''raect'']})')
    Assert-Dep $a 'reqeusts' $null 1
    Assert-Dep $a 'raect' $null 1
    $crlf = Read-PcgRepoManifest -RelPath 'setup.py' -Kind 'setup.py' -Text ("setup(`r`n  install_requires=[`r`n    'a1',`r`n    'b2'`r`n  ]`r`n)`r`n")
    Assert-Dep $crlf 'a1' $null 3
    Assert-Dep $crlf 'b2' $null 4
    $cr = Read-PcgRepoManifest -RelPath 'setup.py' -Kind 'setup.py' -Text ("setup(`r  install_requires=[`r    'a1',`r    'b2'`r  ]`r)`r")
    Assert-Dep $cr 'b2' $null 4
    $tq = Read-Manifest 'setup.py' @('setup(install_requires=["""zz-one""", ''''''zz-two''''''])')
    Assert-Dep $tq 'zz-one' $null 1
    Assert-Dep $tq 'zz-two' $null 1
    $ign = Read-Manifest 'setup.py' @(
        '# install_requires=["evil-in-comment"]',
        'DESC = "install_requires=[''evil-in-string'']"',
        'my_install_requires = ["evil-other-name"]',
        'setup(description=DESC)')
    Assert-Equal 0 @($ign.Deps).Count 'keyword inside a comment, a string or another name'
}

Invoke-Case 'setup.py: value passed as a variable, call, comprehension or f-string -> nothing judged, no error' {
    $m = Read-Manifest 'setup.py' @(
        'import os',
        'REQS = ["reqeusts"]',
        'EXTRA = {"a": ["raect"]}',
        'setup(',
        '    install_requires=REQS,',
        '    setup_requires=get_reqs(),',
        '    extras_require=EXTRA,',
        ')')
    Assert-Equal 0 @($m.Deps).Count 'variables and calls are not judged'
    $m2 = Read-Manifest 'setup.py' @(
        'setup(install_requires=[l.strip() for l in open("requirements.txt")], extras_require={"a": read_list("reqs.txt"), "b": [f"zz-{v}" for v in VS]})')
    Assert-Equal 0 @($m2.Deps).Count 'comprehension and call arguments are not judged'
    $m3 = Read-Manifest 'setup.py' @('setup(install_requires=[f"pkg-{V}", "plain-name"])')
    Assert-Equal 1 @($m3.Deps).Count 'f-string with a replacement field skipped, plain string read'
    Assert-Dep $m3 'plain-name' $null 1
    foreach ($broken in @('setup(install_requires=[', 'setup(install_requires=["a", ', 'install_requires =', 'setup(install_requires=[''unterminated, "x"])')) {
        $b = Read-PcgRepoManifest -RelPath 'setup.py' -Kind 'setup.py' -Text $broken
        Assert-True ($null -ne $b) 'a half-written setup.py is read, not an error'
    }
}

Invoke-Case 'setup.py: names that are fine produce no finding' {
    $m = Read-Manifest 'setup.py' @('from setuptools import setup', 'setup(install_requires=[''requests'', ''numpy>=1.26; python_version>="3.9"''])')
    Assert-Equal 2 @($m.Deps).Count 'two dependencies'
    Assert-Dep $m 'requests' $null 2
    Assert-Dep $m 'numpy' $null 2
    foreach ($d in @($m.Deps)) { Assert-Equal 0 (Get-SetupSpecs $d 'setup.py').Count ('no finding for ' + $d.Name) }
}

Invoke-Case 'setup.cfg: [options] install_requires / setup_requires and [options.extras_require]' {
    $m = Read-Manifest 'setup.cfg' @(
        '[metadata]',
        'name = demo',
        '',
        '[options]',
        'packages = find:',
        'install_requires =',
        '    requests>=2.0',
        '    reqeusts==2.0.0  # typo',
        '    numpy>=1.26; python_version>="3.9"',
        'setup_requires = setuptools_scm',
        '',
        '[options.extras_require]',
        'dev =',
        '    pytest==8.0.0',
        '    py_yaml',
        'docs = sphinx>=7, furo',
        '',
        '[options.entry_points]',
        'console_scripts =',
        '    demo = demo:main')
    Assert-Equal 'pypi' $m.Ecosystem 'ecosystem'
    Assert-Dep $m 'requests' $null 7
    Assert-Dep $m 'reqeusts' '2.0.0' 8
    Assert-Dep $m 'numpy' $null 9
    Assert-Dep $m 'setuptools_scm' $null 10
    Assert-Dep $m 'pytest' '8.0.0' 14
    Assert-Dep $m 'py_yaml' $null 15
    Assert-Dep $m 'sphinx' $null 16
    Assert-Dep $m 'furo' $null 16
    $names = @($m.Deps | ForEach-Object { $_.Name })
    foreach ($bad in @('demo', 'find:', 'console_scripts', 'dev', 'docs', 'name')) { Assert-True ($names -cnotcontains $bad) ('not a dependency: ' + $bad) }
    $s = @(Get-SetupSpecs (Find-Dep $m 'reqeusts') 'setup.cfg' | Where-Object { $_.RuleId -ceq 'R-DEP-02' })
    Assert-Equal 1 $s.Count 'R-DEP-02 expected'
    Assert-Equal 'setup.cfg:8' $s[0].Location 'location'
}

Invoke-Case 'setup.cfg: value on the key line, file:/attr: values, other sections and comments ignored' {
    $m = Read-Manifest 'setup.cfg' @(
        '[options]',
        '# install_requires = evil-commented',
        'install_requires = reqeusts, raect',
        '',
        '[options.extras_require]',
        'a = file: extra-requirements.txt',
        'b = attr: pkg.EXTRA',
        '',
        '[other]',
        'install_requires = evil-other-section')
    Assert-Equal 2 @($m.Deps).Count 'two names from the key line'
    Assert-Dep $m 'reqeusts' $null 3
    Assert-Dep $m 'raect' $null 3
    $v = Read-Manifest 'setup.cfg' @('[options]', 'install-requires =', '    zz-dash-key', 'install_requires = file: requirements.txt')
    Assert-Dep $v 'zz-dash-key' $null 3
    Assert-Equal 1 @($v.Deps).Count 'dash spelling of the key counts; file: value is not a name'
}

Invoke-Case 'engine: setup.py and setup.cfg in a folder reach the name judgement with <file>:<line>' {
    $routed = $false
    $rec = @{ LName = 'setup.py'; Ext = '.py' }
    if (Test-PcgRepoFunction -Name 'Test-PcgRepoManifestCandidate') { $routed = [bool](Test-PcgRepoManifestCandidate -Rec $rec) }
    Assert-True $routed 'engine\repo\repo.ps1 does not send setup.py to the dependency half (add setup.py and setup.cfg to PcgRepoManifestNames)'
    $dir = Join-Path $TestRoot 'e2e-setup'
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    $nl = "`n"
    $enc = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText((Join-Path $dir 'setup.py'), ('from setuptools import setup' + $nl + $nl + 'setup(name="demo", install_requires=["reqeusts>=2.0"])' + $nl), $enc)
    [System.IO.File]::WriteAllText((Join-Path $dir 'setup.cfg'), ('[metadata]' + $nl + 'name = demo' + $nl + $nl + '[options]' + $nl + 'install_requires =' + $nl + '    c1ick' + $nl + '    requests>=2.0' + $nl), $enc)
    $savedHome = $env:PCGUARD_HOME
    $env:PCGUARD_HOME = Join-Path $TestRoot 'e2e-home'
    New-Item -ItemType Directory -Force -Path $env:PCGUARD_HOME | Out-Null
    try {
        $v = Invoke-PcgRepoCheck -Path $dir -Online $false
    } finally {
        $env:PCGUARD_HOME = $savedHome
    }
    $locs = @()
    foreach ($f in @($v.findings)) { if (([string]$f.rule_id -ceq 'R-DEP-02')) { $locs += [string]$f.location } }
    Assert-True ($locs -ccontains 'setup.py:3') 'R-DEP-02 at setup.py:3'
    Assert-True ($locs -ccontains 'setup.cfg:6') 'R-DEP-02 at setup.cfg:6 (digit substitution)'
    Assert-Equal 2 $locs.Count 'one R-DEP-02 per look-alike name, none for requests'
    Assert-True (@($v.ecosystems) -ccontains 'pypi') 'ecosystem pypi'
}

Invoke-Case 'Pipfile: packages, dev-packages, [[source]] url' {
    $m = Read-Manifest 'Pipfile' @(
        '[[source]]',
        'url = "https://pypi.org/simple"',
        'name = "pypi"',
        '',
        '[[source]]',
        'url = "https://pypi.private.example.test/simple"',
        '',
        '[packages]',
        'requests = "==2.31.0"',
        'flask = "*"',
        'gp = {git = "https://git.example.test/gp.git", ref = "main"}',
        '',
        '[dev-packages]',
        'pytest = {version = "==8.0.0"}')
    Assert-Dep $m 'requests' '2.31.0' 9
    Assert-Dep $m 'flask' $null 10
    Assert-Dep $m 'gp' $null 11 'git+https://git.example.test/gp.git'
    Assert-Dep $m 'pytest' '8.0.0' 14
    Assert-Equal 'registry:2,registry:6,spec:11' ((Get-SourceKinds $m) -join ',') 'sources'
}

Invoke-Case 'Pipfile.lock: default, develop, _meta.sources' {
    $m = Read-Manifest 'Pipfile.lock' @(
        '{',
        '  "_meta": {',
        '    "sources": [',
        '      { "name": "pypi", "url": "https://pypi.org/simple", "verify_ssl": true }',
        '    ]',
        '  },',
        '  "default": {',
        '    "requests": { "hashes": [], "version": "==2.31.0" },',
        '    "gp": { "git": "https://git.example.test/gp.git", "ref": "abc" }',
        '  },',
        '  "develop": {',
        '    "pytest": { "version": "==8.0.0" }',
        '  }',
        '}')
    Assert-Dep $m 'requests' '2.31.0' 8
    Assert-Dep $m 'gp' $null 9 'git+https://git.example.test/gp.git'
    Assert-Dep $m 'pytest' '8.0.0' 12
    Assert-Equal 'registry:4,spec:9' ((Get-SourceKinds $m) -join ',') 'sources'
}

Invoke-Case 'poetry.lock: [[package]] name/version, [package.source] git and legacy' {
    $m = Read-Manifest 'poetry.lock' @(
        '[[package]]',
        'name = "requests"',
        'version = "2.31.0"',
        'description = "HTTP"',
        '',
        '[package.dependencies]',
        'idna = ">=2.5"',
        '',
        '[[package]]',
        'name = "gp"',
        'version = "0.1.0"',
        '',
        '[package.source]',
        'type = "git"',
        'url = "https://git.example.test/gp.git"',
        '',
        '[[package]]',
        'name = "priv"',
        'version = "1.0.0"',
        '',
        '[package.source]',
        'type = "legacy"',
        'url = "https://pypi.private.example.test/simple"',
        '',
        '[metadata]',
        'lock-version = "2.0"')
    Assert-Dep $m 'requests' '2.31.0' 2
    Assert-Dep $m 'gp' '0.1.0' 10 'https://git.example.test/gp.git'
    Assert-Dep $m 'priv' '1.0.0' 18
    $names = @($m.Deps | ForEach-Object { $_.Name })
    Assert-True ($names -cnotcontains 'idna') 'dependency ranges of a package are not packages'
    Assert-Equal 'git:15,resolved:23' ((Get-SourceKinds $m) -join ',') 'sources'
}

Invoke-Case 'composer.json: require/require-dev without platform packages, repositories' {
    $m = Read-Manifest 'composer.json' @(
        '{',
        '  "require": {',
        '    "php": ">=8.1",',
        '    "ext-json": "*",',
        '    "lib-curl": "*",',
        '    "monolog/monolog": "3.5.0",',
        '    "guzzlehttp/guzzle": "^7.0"',
        '  },',
        '  "require-dev": { "phpunit/phpunit": "v10.5.0" },',
        '  "repositories": [',
        '    { "type": "vcs", "url": "https://git.example.test/acme/lib" },',
        '    { "type": "package", "package": { "name": "a/b" } }',
        '  ]',
        '}')
    Assert-Dep $m 'monolog/monolog' '3.5.0' 6
    Assert-Dep $m 'guzzlehttp/guzzle' $null 7
    Assert-Dep $m 'phpunit/phpunit' '10.5.0' 9
    $names = @($m.Deps | ForEach-Object { $_.Name })
    foreach ($p in @('php', 'ext-json', 'lib-curl')) { Assert-True ($names -cnotcontains $p) 'platform package listed' }
    Assert-Equal 'registry:11,registry:12' ((Get-SourceKinds $m) -join ',') 'sources'
}

Invoke-Case 'composer.lock: packages and packages-dev, dist url, git source when dist is missing' {
    $m = Read-Manifest 'composer.lock' @(
        '{',
        '  "packages": [',
        '    {',
        '      "name": "monolog/monolog",',
        '      "version": "3.5.0",',
        '      "source": { "type": "git", "url": "https://github.com/x/monolog.git" },',
        '      "dist": { "type": "zip", "url": "https://api.github.com/repos/x/monolog/zipball/abc" }',
        '    },',
        '    {',
        '      "name": "acme/nodist",',
        '      "version": "dev-main",',
        '      "source": { "type": "git", "url": "https://git.example.test/acme/nodist.git" }',
        '    }',
        '  ],',
        '  "packages-dev": [',
        '    { "name": "acme/devpkg", "version": "1.0.0",',
        '      "dist": { "type": "zip", "url": "https://dist.example.test/devpkg.zip" } }',
        '  ]',
        '}')
    Assert-Dep $m 'monolog/monolog' '3.5.0' 4 'https://api.github.com/repos/x/monolog/zipball/abc'
    Assert-Dep $m 'acme/nodist' 'dev-main' 10 'https://git.example.test/acme/nodist.git'
    Assert-Dep $m 'acme/devpkg' '1.0.0' 16
    Assert-Equal 'resolved:7,git:12,resolved:17' ((Get-SourceKinds $m) -join ',') 'sources'
}

Invoke-Case '.npmrc and pip.ini: only registry/index keys are read (tokens never kept)' {
    $tokenValue = 'pcgfaketoken' + [Guid]::NewGuid().ToString('N').Substring(0, 8)
    $n = Read-Manifest '.npmrc' @(
        '; comment',
        'registry=https://npm.private.example.test/',
        '@acme:registry=https://npm.acme.example.test/',
        ('//npm.private.example.test/:_authToken=' + $tokenValue),
        'save-exact=true')
    Assert-Equal 'registry:2,registry:3' ((Get-SourceKinds $n) -join ',') 'npmrc sources'
    foreach ($s in @($n.Sources)) { Assert-True ($s.Url.IndexOf($tokenValue) -lt 0) 'token kept' }
    Assert-Equal 0 @($n.Deps).Count 'npmrc has no packages'

    $p = Read-Manifest 'pip.ini' @(
        '[global]',
        'index-url = https://pypi.private.example.test/simple',
        'extra-index-url =',
        '    https://extra1.example.test/simple',
        '    https://extra2.example.test/simple',
        'timeout = 60')
    Assert-Equal 'registry:2,registry:4,registry:5' ((Get-SourceKinds $p) -join ',') 'pip.ini sources'
}

Invoke-Case 'installed-name: node_modules package.json, installed.json v2, dist-info METADATA' {
    $a = Read-Manifest 'node_modules/@s/left/package.json' @('{', '  "version": "1.0.0",', '  "name": "@s/left"', '}')
    Assert-Equal 'npm' $a.Ecosystem 'npm'
    Assert-Dep $a '@s/left' '1.0.0' 3
    $b = Read-Manifest 'vendor/composer/installed.json' @('{', '  "packages": [', '    { "name": "acme/one", "version": "1.0.0" },', '    {', '      "name": "acme/two", "version": "2.0.0" }', '  ]', '}')
    Assert-Equal 'composer' $b.Ecosystem 'composer'
    Assert-Dep $b 'acme/one' '1.0.0' 3
    Assert-Dep $b 'acme/two' '2.0.0' 5
    $c = Read-Manifest 'site-packages/pcg_demo-1.2.dist-info/METADATA' @('Metadata-Version: 2.1', 'Name: pcg_demo', 'Version: 1.2', '', 'Name: not-this')
    Assert-Equal 'pypi' $c.Ecosystem 'pypi'
    Assert-Dep $c 'pcg_demo' '1.2' 2
    Assert-Equal 1 @($c.Deps).Count 'body text ignored'
}

Invoke-Case 'reader limits: broken JSON -> $null; over 2 MB -> first 2 MB read and Truncated' {
    $kind = Get-PcgRepoManifestKind -RelPath 'package.json'
    Assert-Equal $null (Read-PcgRepoManifest -RelPath 'package.json' -Kind $kind.Kind -Text '{ "dependencies": { "a": ') 'broken JSON'
    Assert-Equal $null (Read-PcgRepoManifest -RelPath 'composer.lock' -Kind 'composer.lock' -Text 'not json') 'not JSON'
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append("pcg-first==1.0.0`n")
    while ($sb.Length -lt 2200000) { [void]$sb.Append("# filler filler filler filler filler filler filler filler filler`n") }
    [void]$sb.Append("pcg-after-limit==1.0.0`n")
    $m = Read-PcgRepoManifest -RelPath 'requirements.txt' -Kind 'requirements' -Text $sb.ToString()
    Assert-True ($null -ne $m) 'large file parsed'
    Assert-True ([bool]$m.Truncated) 'Truncated flag'
    $names = @($m.Deps | ForEach-Object { $_.Name })
    Assert-True ($names -ccontains 'pcg-first') 'first part read'
    Assert-True ($names -cnotcontains 'pcg-after-limit') 'text after 2 MB not read'
    $small = Read-PcgRepoManifest -RelPath 'requirements.txt' -Kind 'requirements' -Text "a==1.0`n"
    Assert-True (-not [bool]$small.Truncated) 'small file not truncated'
}

# ---------- sources ----------

function New-Src { param([string]$Url, [int]$Line, [string]$Kind) return @{ Url = $Url; Line = $Line; Kind = $Kind; Name = $null } }

Invoke-Case 'sources: official hosts clean; other https host R-SRC-01 grouped per host with count' {
    $src = @(
        (New-Src 'https://registry.npmjs.org/a/-/a-1.0.0.tgz' 3 'resolved'),
        (New-Src 'https://registry.yarnpkg.com/b/-/b-1.0.0.tgz' 4 'resolved'),
        (New-Src 'https://npm.private.example.test/c/-/c-1.0.0.tgz' 5 'resolved'),
        (New-Src 'https://npm.private.example.test/d/-/d-1.0.0.tgz' 9 'resolved'))
    $specs = @(Get-PcgRepoSourceSpecs -Ecosystem 'npm' -Sources $src -RelPath 'sub\package-lock.json' -Kind 'package-lock.json')
    Assert-Equal 1 $specs.Count 'one grouped finding'
    Assert-Equal 'R-SRC-01' $specs[0].RuleId 'rule'
    Assert-Equal 'sub/package-lock.json:5' $specs[0].Location 'first line, forward slashes'
    Assert-True ($specs[0].Evidence.Contains('2')) 'count in evidence'
    $py = @(Get-PcgRepoSourceSpecs -Ecosystem 'pypi' -Sources @((New-Src 'https://files.pythonhosted.org/x.whl' 1 'resolved'), (New-Src 'https://pypi.org/simple' 2 'registry')) -RelPath 'poetry.lock' -Kind 'poetry.lock')
    Assert-Equal 0 $py.Count 'PyPI official hosts'
    $co = @(Get-PcgRepoSourceSpecs -Ecosystem 'composer' -Sources @((New-Src 'https://api.github.com/repos/a/b/zipball/c' 1 'resolved'), (New-Src 'https://codeload.github.com/a/b/legacy.zip/c' 2 'resolved'), (New-Src 'https://repo.packagist.org/p2/a/b.json' 3 'resolved')) -RelPath 'composer.lock' -Kind 'composer.lock')
    Assert-Equal 0 $co.Count 'Composer official hosts'
}

Invoke-Case 'sources: http/git/file/github forms are R-SRC-02; spec and git kinds always R-SRC-02' {
    $src = @(
        (New-Src 'http://registry.npmjs.org/a.tgz' 1 'resolved'),
        (New-Src ('git+ssh://git' + [char]0x40 + 'git.example.test/a.git') 2 'resolved'),
        (New-Src 'file:../local' 3 'spec'),
        (New-Src 'github:user/repo' 4 'spec'),
        (New-Src 'https://git.example.test/r.git' 5 'git'))
    $specs = @(Get-PcgRepoSourceSpecs -Ecosystem 'npm' -Sources $src -RelPath 'package.json' -Kind 'package.json')
    Assert-Equal 5 $specs.Count 'five findings'
    foreach ($s in $specs) { Assert-Equal 'R-SRC-02' $s.RuleId 'rule' }
}

Invoke-Case 'sources: private registry settings R-SRC-03, official registry setting clean' {
    $specs = @(Get-PcgRepoSourceSpecs -Ecosystem 'npm' -Sources @((New-Src 'https://registry.npmjs.org/' 1 'registry'), (New-Src 'https://npm.private.example.test/' 2 'registry')) -RelPath '.npmrc' -Kind 'npmrc')
    Assert-Equal 1 $specs.Count 'one'
    Assert-Equal 'R-SRC-03' $specs[0].RuleId 'rule'
    Assert-Equal '.npmrc:2' $specs[0].Location 'location'
    $co = @(Get-PcgRepoSourceSpecs -Ecosystem 'composer' -Sources @((New-Src 'type:package' 12 'registry')) -RelPath 'composer.json' -Kind 'composer.json')
    Assert-Equal 'R-SRC-03' $co[0].RuleId 'inline package repository'
}

Invoke-Case 'sources: user/password and query string never reach the evidence' {
    $secret = 'pcgpw' + [Guid]::NewGuid().ToString('N').Substring(0, 8)
    $q = 'pcgq' + [Guid]::NewGuid().ToString('N').Substring(0, 8)
    $src = @((New-Src ('https://user:' + $secret + '@npm.private.example.test/x.tgz?token=' + $q + '#frag') 1 'resolved'),
             (New-Src ('git' + [char]0x40 + 'git.example.test:' + 'acme/r.git') 2 'git'))
    $specs = @(Get-PcgRepoSourceSpecs -Ecosystem 'npm' -Sources $src -RelPath 'package-lock.json' -Kind 'package-lock.json')
    Assert-Equal 2 $specs.Count 'two findings'
    foreach ($s in $specs) {
        Assert-True ($s.Evidence.IndexOf($secret) -lt 0) 'password in evidence'
        Assert-True ($s.Evidence.IndexOf($q) -lt 0) 'query value in evidence'
        Assert-True ($s.Evidence.IndexOf('user:') -lt 0) 'userinfo in evidence'
    }
}

Invoke-Case 'findings: specs become Findings with the 9 fields (rules file has every R-DEP/R-SRC/R-OSV id)' {
    foreach ($id in @('R-DEP-01', 'R-DEP-02', 'R-DEP-03', 'R-DEP-04', 'R-SRC-01', 'R-SRC-02', 'R-SRC-03', 'R-OSV-01')) {
        $f = New-PcgRepoFinding -Spec @{ RuleId = $id; Evidence = 'x'; Location = 'a:1'; Package = $null } -Lang 'ko'
        Assert-True ($null -ne $f) ('rule missing from rules file: ' + $id)
        Assert-Equal ($FindingFields -join ',') (@($f.Keys) -join ',') 'finding fields'
        Assert-True (([string]$f.why).Length -gt 0) 'why empty'
    }
}

# ---------- Invoke-PcgPackageCheck (in-process) ----------

Invoke-Case 'package check: offline -> RP-01 sentence with list date, online_lookup disabled, findings carry package' {
    $v = Invoke-PcgPackageCheck -Ecosystem 'npm' -Name 'raect' -Version $null -Online $false
    Assert-Equal ($RepoFields -join ',') (@($v.Keys) -join ',') 'RepoVerdict key order'
    Assert-Equal 'check-package' $v.tool 'tool'
    Assert-Equal 'caution' $v.verdict 'verdict'
    Assert-Equal 'npm' ((@($v.ecosystems)) -join ',') 'ecosystems'
    Assert-Equal 'npm' ((@($v.deep)) -join ',') 'deep'
    Assert-Equal 0 @($v.lite).Count 'lite'
    Assert-Equal 0 @($v.auto_run).Count 'auto_run'
    Assert-Equal 0 ([int]$v.files_scanned) 'files_scanned'
    Assert-Equal $false ([bool]$v.online_lookup.enabled) 'online disabled'
    Assert-Equal 0 ([int]$v.online_lookup.sent_count) 'sent_count'
    Assert-Equal '2026-09-30' ([string]$v.online_lookup.list_date) 'list_date'
    Assert-Equal 0 @($v.not_checked).Count 'lookup off by setting: nothing in not_checked'
    $nt = @($v.notes)
    Assert-Equal 1 $nt.Count 'one RP-01 note'
    Assert-True ($nt[0].Contains('2026-09-30')) 'RP-01 note carries the list date'
    $f = @($v.findings)
    Assert-Equal 1 $f.Count 'one finding'
    Assert-True ($f[0] -is [System.Collections.IDictionary]) 'finding is an object, not a nested array'
    Assert-Equal 'R-DEP-02' ([string]$f[0].rule_id) 'rule'
    Assert-Equal $null $f[0].location 'check-package location is null'
    Assert-Equal 'raect' ([string]$f[0].package.name) 'package.name'
}

Invoke-Case 'package check: clean name offline is "safe" on the built-in list, with the RP-01 note' {
    $v = Invoke-PcgPackageCheck -Ecosystem 'pypi' -Name 'requests' -Version '2.31.0' -Online $false
    Assert-Equal 0 @($v.findings).Count 'no findings'
    Assert-Equal 'safe' $v.verdict 'built-in list checked, nothing found'
    Assert-Equal 1 @($v.notes).Count 'RP-01 note says the newest list was not consulted'
}

Invoke-Case 'package check: malicious name -> danger' {
    $v = Invoke-PcgPackageCheck -Ecosystem 'npm' -Name 'pcg-fake-evil' -Online $false
    Assert-Equal 'danger' $v.verdict 'verdict'
    $v = Invoke-PcgPackageCheck -Ecosystem 'npm' -Name 'pcg-fake-ver' -Version '1.2.3' -Online $false
    Assert-Equal 'danger' $v.verdict 'versioned'
    Assert-Equal 'R-DEP-04' ([string]@($v.findings)[0].rule_id) 'R-DEP-04'
}

# ---------- CLI ----------

function New-CaseDir {
    $global:CaseNo++
    $d = Join-Path $TestRoot ('case-' + $global:CaseNo)
    New-Item -ItemType Directory -Force -Path $d | Out-Null
    return $d
}

function Invoke-Cli {
    param([string]$ArgText, [string]$HomeDir, [int]$TimeoutSec = 120)
    if (-not (Test-Path -LiteralPath $CheckPackage -PathType Leaf)) { throw 'engine\check-package.ps1 is missing' }
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $PsExe
    $psi.Arguments = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + $CheckPackage + '" ' + $ArgText
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.EnvironmentVariables['PSModulePath'] = $MachinePath
    $psi.EnvironmentVariables['PCGUARD_HOME'] = $HomeDir
    $proc = [System.Diagnostics.Process]::Start($psi)
    $proc.StandardInput.Close()
    $outMs = New-Object System.IO.MemoryStream
    $errMs = New-Object System.IO.MemoryStream
    $t1 = $proc.StandardOutput.BaseStream.CopyToAsync($outMs)
    $t2 = $proc.StandardError.BaseStream.CopyToAsync($errMs)
    if (-not $proc.WaitForExit($TimeoutSec * 1000)) {
        try { $proc.Kill() } catch { }
        throw ('check-package.ps1 did not finish within ' + $TimeoutSec + ' seconds')
    }
    [void]$t1.Wait(10000)
    [void]$t2.Wait(10000)
    return [pscustomobject]@{ ExitCode = $proc.ExitCode; Out = $outMs.ToArray(); Err = $errMs.ToArray() }
}

function Get-CliJson {
    param($R)
    Assert-Equal 0 $R.ExitCode 'exit code'
    Assert-True ($R.Out.Length -gt 0) 'stdout empty'
    Assert-True (-not (($R.Out.Length -ge 3) -and ($R.Out[0] -eq 0xEF) -and ($R.Out[1] -eq 0xBB) -and ($R.Out[2] -eq 0xBF))) 'stdout starts with a BOM'
    $text = (New-Object System.Text.UTF8Encoding($false, $true)).GetString($R.Out).TrimEnd("`r", "`n")
    Assert-True ($text.IndexOf("`n") -lt 0) 'stdout is more than one line'
    return (ConvertFrom-Json -InputObject $text)
}

function Assert-Usage {
    param($R, [string]$What)
    Assert-Equal 1 $R.ExitCode ('exit code for ' + $What)
    Assert-Equal 0 $R.Out.Length ('stdout must be empty for ' + $What)
    $err = (New-Object System.Text.UTF8Encoding($false)).GetString($R.Err).Trim()
    Assert-True ($err.Length -gt 0) ('stderr empty for ' + $What)
    Assert-True ($err.IndexOf("`n") -lt 0) ('stderr more than one line for ' + $What)
    Assert-True ($err.IndexOf('at line') -lt 0 -and $err.IndexOf('Exception') -lt 0) ('stack trace on stderr for ' + $What)
}

Invoke-Case 'CLI usage errors: exit 1, one stderr line, empty stdout' {
    $h = New-CaseDir
    Assert-Usage (Invoke-Cli '-Ecosystem maven -Name "x"' $h) 'bad ecosystem'
    Assert-Usage (Invoke-Cli '-Ecosystem npm' $h) 'missing name'
    Assert-Usage (Invoke-Cli '-Name "react"' $h) 'missing ecosystem'
    Assert-Usage (Invoke-Cli '-Ecosystem npm -Name "   "' $h) 'blank name'
    Assert-Usage (Invoke-Cli ('-Ecosystem npm -Name "' + ('a' * 215) + '"') $h) 'name over 214'
    Assert-Usage (Invoke-Cli ('-Ecosystem npm -Name "a' + [char]9 + 'b"') $h) 'control character'
    Assert-Usage (Invoke-Cli '-Ecosystem npm -Name "react@"' $h) 'empty @version'
    Assert-Usage (Invoke-Cli '-Ecosystem npm -Name "react@1.0.0" -Version "2.0.0"' $h) 'conflicting versions'
    Assert-Usage (Invoke-Cli '-Ecosystem npm -Name "react" extra' $h) 'extra argument'
    Assert-True (-not (Test-Path -LiteralPath (Join-Path (Join-Path $h 'logs') 'events.jsonl'))) 'usage errors write no event'
}

if ($ListsPresent) {
    Invoke-Case 'CLI: offline verdict, RP-01 line, scoped @version split, exit 0' {
        $h = New-CaseDir
        $name = '@pcg-scope/re' + [char]0x0430 + 'ct@1.2.3'
        $j = Get-CliJson (Invoke-Cli ('-Ecosystem NPM -Name "' + $name + '"') $h)
        Assert-Equal ($RepoFields -join ',') (@($j.PSObject.Properties | ForEach-Object { $_.Name }) -join ',') 'key order'
        Assert-Equal 'check-package' $j.tool 'tool'
        Assert-Equal 'danger' $j.verdict 'R-DEP-03 is danger'
        $f = @($j.findings | Where-Object { $_.rule_id -ceq 'R-DEP-03' })
        Assert-Equal 1 $f.Count 'R-DEP-03 finding'
        Assert-Equal ('@pcg-scope/re' + [char]0x0430 + 'ct') ([string]$f[0].package.name) 'name split at the last @ (scope kept)'
        Assert-Equal '1.2.3' ([string]$f[0].package.version) 'version split'
        Assert-Equal $false ([bool]$j.online_lookup.enabled) 'online off by default'
        Assert-True (@($j.notes).Count -ge 1) 'RP-01 note present'
        $ld = [string]$j.online_lookup.list_date
        if ($ld.Length -gt 0) { Assert-True ((@($j.notes) -join ' ').Contains($ld)) 'RP-01 note carries the list date' }
    }

    Invoke-Case 'CLI: -Version alone, clean popular name offline is safe with the RP-01 note' {
        $h = New-CaseDir
        $j = Get-CliJson (Invoke-Cli '-Ecosystem pypi -Name "requests" -Version "2.31.0"' $h)
        Assert-Equal 0 @($j.findings | Where-Object { $_.severity -cne 'info' }).Count 'no caution/danger'
        Assert-Equal 'safe' $j.verdict 'built-in list checked, nothing found'
        Assert-True (@($j.notes).Count -ge 1) 'RP-01 note present'
    }

    if ($KindAccepted) {
        Invoke-Case 'CLI events: one line, kind check_package, count 1, no name' {
            $h = New-CaseDir
            $j = Get-CliJson (Invoke-Cli '-Ecosystem npm -Name "pcgtokname"' $h)
            $lines = @(Get-Content -LiteralPath (Join-Path (Join-Path $h 'logs') 'events.jsonl') -Encoding UTF8 | Where-Object { $_.Trim().Length -gt 0 })
            Assert-Equal 1 $lines.Count 'event lines'
            $e = ConvertFrom-Json -InputObject $lines[0]
            Assert-Equal ($EventFields -join ',') (@($e.PSObject.Properties | ForEach-Object { $_.Name }) -join ',') 'event fields'
            Assert-Equal 'check_package' $e.kind 'kind'
            Assert-Equal 1 ([int]$e.count) 'count'
            Assert-Equal ([string]$j.verdict) ([string]$e.verdict) 'verdict'
            Assert-True ($lines[0].IndexOf('pcgtokname') -lt 0) 'package name leaked into the event'
        }
    } else {
        Invoke-Case 'CLI events: kind check_package not yet accepted by common (pending change request)' {
            $h = New-CaseDir
            $null = Get-CliJson (Invoke-Cli '-Ecosystem npm -Name "pcgtokname"' $h)
            $log = Join-Path (Join-Path $h 'logs') 'events.jsonl'
            if (Test-Path -LiteralPath $log) {
                foreach ($l in @(Get-Content -LiteralPath $log -Encoding UTF8)) {
                    if ($l.Trim().Length -eq 0) { continue }
                    Assert-True ($l.IndexOf('pcgtokname') -lt 0) 'package name leaked into the event'
                    $ok = $true
                    try { $null = ConvertFrom-Json -InputObject $l } catch { $ok = $false }
                    Assert-True $ok 'events.jsonl holds a broken line'
                }
            }
        }
    }
} else {
    Invoke-Case 'CLI verdict cases (pending: rules\lists\packages-*.json not written yet)' {
        Write-Host '  pending: list files missing, CLI verdict/event cases skipped'
    }
}

Complete-Tests
