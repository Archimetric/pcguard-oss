. "$PSScriptRoot\lib\testlib.ps1"

# t_manifest.ps1 - structure checks for .claude-plugin\plugin.json and marketplace.json
# PowerShell 5.1 compatible, pure ASCII.

$script:RepoRoot = Split-Path -Parent $PSScriptRoot
$script:PluginPath = Join-Path $script:RepoRoot '.claude-plugin\plugin.json'
$script:MarketPath = Join-Path $script:RepoRoot '.claude-plugin\marketplace.json'

function Read-Utf8Strict([string]$Path) {
    # Returns @{ Bytes; Text; Error }. Strict UTF-8 decode (throws on invalid bytes).
    $r = @{ Bytes = $null; Text = $null; Error = $null }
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

function Test-HasProp($Obj, [string]$Name) {
    if ($null -eq $Obj) { return $false }
    return (@($Obj.PSObject.Properties.Name) -contains $Name)
}

function Get-AllStrings($Node) {
    # Collects every key name and every string value, recursively.
    $out = New-Object System.Collections.ArrayList
    if ($null -eq $Node) { return @() }
    if ($Node -is [string]) {
        [void]$out.Add($Node)
    } elseif ($Node -is [System.Collections.IEnumerable]) {
        foreach ($item in $Node) { foreach ($s in (Get-AllStrings $item)) { [void]$out.Add($s) } }
    } elseif ($Node -is [System.Management.Automation.PSCustomObject]) {
        foreach ($p in $Node.PSObject.Properties) {
            [void]$out.Add([string]$p.Name)
            foreach ($s in (Get-AllStrings $p.Value)) { [void]$out.Add($s) }
        }
    }
    return @($out)
}

$script:Files = @{}
foreach ($pair in @(@('plugin', $script:PluginPath), @('market', $script:MarketPath))) {
    $raw = Read-Utf8Strict $pair[1]
    $obj = $null
    $parseErr = $raw.Error
    if ($null -eq $parseErr) {
        try { $obj = $raw.Text | ConvertFrom-Json } catch { $parseErr = $_.Exception.Message }
    }
    $script:Files[$pair[0]] = @{ Path = $pair[1]; Raw = $raw; Obj = $obj; Err = $parseErr }
}
$plugin = $script:Files['plugin'].Obj
$market = $script:Files['market'].Obj

Invoke-Case 'manifest: both files parse as strict UTF-8 JSON' {
    foreach ($k in @('plugin', 'market')) {
        $f = $script:Files[$k]
        Assert-True ($null -eq $f.Err) ("$k parses (error: $($f.Err))")
        Assert-True ($null -ne $f.Obj) "$k yields an object"
    }
}

Invoke-Case 'manifest: no UTF-8 BOM' {
    foreach ($k in @('plugin', 'market')) {
        Assert-True (-not (Test-HasBom $script:Files[$k].Raw.Bytes)) "$k has no BOM"
    }
}

Invoke-Case 'plugin.json: name is pcguard-oss and kebab-case' {
    Assert-True (Test-HasProp $plugin 'name') 'plugin has name'
    Assert-Equal 'pcguard-oss' $plugin.name 'plugin name'
    Assert-True ([regex]::IsMatch([string]$plugin.name, '^[a-z0-9]+(-[a-z0-9]+)*$')) 'plugin name is kebab-case'
}

Invoke-Case 'plugin.json: version present, marketplace entries carry no version' {
    Assert-True ((Test-HasProp $plugin 'version') -and -not [string]::IsNullOrWhiteSpace([string]$plugin.version)) 'plugin.json has version'
    Assert-True ([regex]::IsMatch([string]$plugin.version, '^\d+\.\d+\.\d+([-+][0-9A-Za-z.-]+)?$')) 'version looks like semver'
    $entries = @($market.plugins)
    Assert-True ($entries.Count -ge 1) 'marketplace has at least one plugin entry'
    foreach ($e in $entries) {
        Assert-True (-not (Test-HasProp $e 'version')) "marketplace entry '$($e.name)' has no version"
    }
}

Invoke-Case 'plugin.json: no homepage, or homepage is an absolute URL' {
    if (Test-HasProp $plugin 'homepage') {
        $uri = $null
        $ok = [System.Uri]::TryCreate([string]$plugin.homepage, [System.UriKind]::Absolute, [ref]$uri)
        Assert-True $ok 'homepage parses as an absolute URL'
    } else {
        Assert-True $true 'no homepage key (allowed)'
    }
}

Invoke-Case 'plugin.json: no component-path keys for default dirs' {
    foreach ($k in @('skills', 'hooks', 'commands', 'agents')) {
        Assert-True (-not (Test-HasProp $plugin $k)) "plugin.json has no '$k' key"
    }
}

Invoke-Case 'marketplace.json: required keys present' {
    foreach ($k in @('name', 'owner', 'plugins')) {
        Assert-True (Test-HasProp $market $k) "marketplace has '$k'"
    }
    Assert-True (Test-HasProp $market.owner 'name') 'owner.name present'
    Assert-True (-not [string]::IsNullOrWhiteSpace([string]$market.owner.name)) 'owner.name not empty'
    foreach ($e in @($market.plugins)) {
        Assert-True (Test-HasProp $e 'name') 'plugin entry has name'
        Assert-True (Test-HasProp $e 'source') 'plugin entry has source'
    }
}

Invoke-Case 'marketplace.json: plugin at marketplace root uses source ./' {
    foreach ($e in @($market.plugins)) {
        Assert-Equal './' $e.source "entry '$($e.name)' source"
    }
}

Invoke-Case 'marketplace.json: name format' {
    $n = [string]$market.name
    Assert-True ([regex]::IsMatch($n, '^[A-Za-z0-9][A-Za-z0-9._-]*$')) 'marketplace name matches allowed charset'
    Assert-True (-not $n.Contains('..')) "marketplace name has no '..'"
}

Invoke-Case 'marketplace.json: entry name equals plugin.json name' {
    foreach ($e in @($market.plugins)) {
        Assert-Equal $plugin.name $e.name 'marketplace entry name vs plugin.json name'
    }
}

Invoke-Case 'manifests: no email-shaped key or value' {
    $emailRx = '[^\s@]+@[^\s@]+'
    foreach ($k in @('plugin', 'market')) {
        $hits = @(Get-AllStrings $script:Files[$k].Obj | Where-Object { [regex]::IsMatch($_, $emailRx) })
        Assert-Equal 0 $hits.Count "$k has no '@' email-shaped string"
    }
    Assert-True (-not (Test-HasProp $plugin.author 'email')) 'plugin author has no email key'
    Assert-True (-not (Test-HasProp $market.owner 'email')) 'marketplace owner has no email key'
}

Complete-Tests
