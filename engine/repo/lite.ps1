# lite.ps1 - ecosystems and flag-only ecosystems (RX, R-LITE-01..05) for the
# repository engine (Windows PowerShell 5.1). Loaded by repo.ps1.
#
#   Get-PcgRepoEcosystemOf      ecosystem a file marks (CONTRACT section 4 list)
#   Invoke-PcgRepoLiteByName    flags known from the name (build.rs, *.props, ...)
#   Test-PcgRepoLiteContentFile / Invoke-PcgRepoLiteContent
#                               flags that need a look inside (Cargo.toml, pom.xml, *.gemspec)
#   Find-PcgRepoLiteGo          //go:generate lines (called from the code scan)
#   Add-PcgRepoLiteNotChecked   "<ecosystem>: flagged only" lines
#   Get-PcgRepoEcosystemList    found ecosystems in a fixed order
# Rust, .NET, Java, Ruby and Go are only flagged (info), never checked deeply.
# This file must stay pure ASCII.

$script:PcgRepoEcoOrder = @('npm', 'pypi', 'composer', 'rust', 'dotnet', 'java', 'ruby', 'go')
$script:PcgRepoLiteDisplay = @{ rust = 'Rust'; dotnet = '.NET'; java = 'Java'; ruby = 'Ruby'; go = 'Go' }
$script:PcgRepoDotnetExts = @('.csproj', '.fsproj', '.vbproj', '.sln', '.nuspec')

function Get-PcgRepoEcosystemOf {
    param($Rec)
    if ($Rec.Hook) { return $null }
    switch ($Rec.LName) {
        'package.json'     { return 'npm' }
        'setup.py'         { return 'pypi' }
        'setup.cfg'        { return 'pypi' }
        'pyproject.toml'   { return 'pypi' }
        'pipfile'          { return 'pypi' }
        'poetry.lock'      { return 'pypi' }
        'composer.json'    { return 'composer' }
        'composer.lock'    { return 'composer' }
        'cargo.toml'       { return 'rust' }
        'packages.config'  { return 'dotnet' }
        'pom.xml'          { return 'java' }
        'build.gradle'     { return 'java' }
        'build.gradle.kts' { return 'java' }
        'gemfile'          { return 'ruby' }
        'go.mod'           { return 'go' }
    }
    if ($Rec.LName.StartsWith('requirements') -and ($Rec.Ext -eq '.txt')) { return 'pypi' }
    if ($script:PcgRepoDotnetExts -ccontains $Rec.Ext) { return 'dotnet' }
    if ($Rec.Ext -eq '.gemspec') { return 'ruby' }
    return $null
}

function Add-PcgRepoLiteSpec {
    # Internal: one R-LITE finding per file and rule; the ecosystem counts as found.
    param($Ctx, $Rec, [string]$RuleId, [string]$Ecosystem, [int]$Line, [string]$Evidence = '')
    if ($Line -lt 1) { $Line = 1 }
    $ev = Get-PcgRepoText -Key 'ev.lite_file'
    if ($Evidence.Length -gt 0) { $ev = $ev + ': ' + $Evidence }
    Add-PcgRepoSpec -Ctx $Ctx -RuleId $RuleId -Evidence $ev -Location ($Rec.Rel + ':' + $Line) -Key ($Rec.Rel + '|' + $RuleId)
    Add-PcgRepoEcosystem -Ctx $Ctx -Ecosystem $Ecosystem
}

function Invoke-PcgRepoLiteByName {
    param($Ctx, $Rec)
    if ($Rec.Hook) { return }
    $lrel = $Rec.Rel.ToLowerInvariant()
    if ($Rec.LName -eq 'build.rs') { Add-PcgRepoLiteSpec -Ctx $Ctx -Rec $Rec -RuleId 'R-LITE-01' -Ecosystem 'rust' -Line 1 -Evidence $Rec.Name; return }
    if (($Rec.Ext -eq '.props') -or ($Rec.Ext -eq '.targets') -or ($lrel -eq 'tools/install.ps1') -or $lrel.EndsWith('/tools/install.ps1')) {
        Add-PcgRepoLiteSpec -Ctx $Ctx -Rec $Rec -RuleId 'R-LITE-02' -Ecosystem 'dotnet' -Line 1 -Evidence $Rec.Name
        return
    }
    if (($Rec.LName -eq 'build.gradle') -or ($Rec.LName -eq 'build.gradle.kts')) { Add-PcgRepoLiteSpec -Ctx $Ctx -Rec $Rec -RuleId 'R-LITE-03' -Ecosystem 'java' -Line 1 -Evidence $Rec.Name; return }
    if ($Rec.LName -eq 'extconf.rb') { Add-PcgRepoLiteSpec -Ctx $Ctx -Rec $Rec -RuleId 'R-LITE-04' -Ecosystem 'ruby' -Line 1 -Evidence $Rec.Name; return }
}

function Test-PcgRepoLiteContentFile {
    param($Rec)
    if ($Rec.Hook) { return $false }
    return (($Rec.LName -eq 'cargo.toml') -or ($Rec.LName -eq 'pom.xml') -or ($Rec.Ext -eq '.gemspec'))
}

function Find-PcgRepoFirstLine {
    # Internal: first line (1-based) matching Pattern, as @{ No; Text } or $null.
    param([string]$Text, [string]$Pattern)
    $no = 0
    foreach ($raw in $Text.Split([char]10)) {
        $no++
        $line = $raw
        if ($line.Length -gt $script:PcgRepoLineCap) { $line = $line.Substring(0, $script:PcgRepoLineCap) }
        if ([regex]::IsMatch($line, $Pattern)) { return @{ No = $no; Text = $line.Trim() } }
    }
    return $null
}

function Invoke-PcgRepoLiteContent {
    param($Ctx, $Rec, [string]$Text)
    if ($Rec.LName -eq 'cargo.toml') {
        $h = Find-PcgRepoFirstLine -Text $Text -Pattern '^\s*build\s*='
        if ($null -ne $h) { Add-PcgRepoLiteSpec -Ctx $Ctx -Rec $Rec -RuleId 'R-LITE-01' -Ecosystem 'rust' -Line $h.No -Evidence $h.Text }
        return
    }
    if ($Rec.LName -eq 'pom.xml') {
        $h = Find-PcgRepoFirstLine -Text $Text -Pattern '<plugin>|exec-maven-plugin'
        if ($null -ne $h) { Add-PcgRepoLiteSpec -Ctx $Ctx -Rec $Rec -RuleId 'R-LITE-03' -Ecosystem 'java' -Line $h.No -Evidence $h.Text }
        return
    }
    if ($Rec.Ext -eq '.gemspec') {
        $h = Find-PcgRepoFirstLine -Text $Text -Pattern '^\s*[^#]*\bextensions\b'
        if ($null -ne $h) { Add-PcgRepoLiteSpec -Ctx $Ctx -Rec $Rec -RuleId 'R-LITE-04' -Ecosystem 'ruby' -Line $h.No -Evidence $h.Text }
    }
}

function Find-PcgRepoLiteGo {
    # R-LITE-05: a //go:generate directive in a Go file.
    param($Ctx, $Rec, [string]$Text)
    $i = $Text.IndexOf('//go:generate', [System.StringComparison]::Ordinal)
    if ($i -lt 0) { return }
    $ls = 0
    if ($i -gt 0) { $ls = $Text.LastIndexOf([char]10, $i - 1) + 1 }
    $le = $Text.IndexOf([char]10, $i)
    if ($le -lt 0) { $le = $Text.Length }
    $line = $Text.Substring($ls, [Math]::Min($le - $ls, 200)).Trim()
    Add-PcgRepoLiteSpec -Ctx $Ctx -Rec $Rec -RuleId 'R-LITE-05' -Ecosystem 'go' -Line (Get-PcgRepoLineNumber -Text $Text -Index $i) -Evidence $line
}

function Get-PcgRepoEcosystemList {
    param($Ctx)
    $out = @()
    foreach ($e in $script:PcgRepoEcoOrder) { if ($Ctx.Ecosystems.Contains($e)) { $out += $e } }
    return , $out
}

function Add-PcgRepoLiteNotChecked {
    param($Ctx)
    foreach ($e in @('rust', 'dotnet', 'java', 'ruby', 'go')) {
        if ($Ctx.Ecosystems.Contains($e)) {
            Add-PcgRepoNotChecked -Ctx $Ctx -Key 'nc.lite' -Values @($script:PcgRepoLiteDisplay[$e])
        }
    }
}
