# deps.ps1 - dependency manifest reading for RD/RE (Windows PowerShell 5.1).
# Part of engine\repo (owner: E2, see CONTRACT.md 3.1).
#
# Public:
#   Get-PcgRepoManifestKind -RelPath <rel>  -> $null | @{ Ecosystem; Kind }
#   Read-PcgRepoManifest -RelPath -Kind -Text
#       -> $null (cannot parse) | @{ Ecosystem; Deps; Sources; Truncated }
#          Deps    = @( @{ Name; Version; Line; Resolved } )
#          Sources = @( @{ Url; Line; Kind; Name } )
#   Source Kind values (read by source.ps1):
#     resolved  download address written in a lockfile        -> R-SRC-01 / R-SRC-02
#     spec      dependency written as git/url/file/shorthand  -> R-SRC-02
#     git       git repository recorded in a lockfile         -> R-SRC-02
#     registry  registry / index setting                      -> R-SRC-03
#   Truncated = $true when only the first 2 MB of the text was read.
#
# Everything here only reads strings. Nothing is executed, fetched or installed.
# Version is filled only when the manifest pins one exact version.
# This file must stay pure ASCII.

$PcgRepoManifestMaxChars = 2097152
# One exactly pinned release: '1.2.3', '=1.2.3', '==1.2.3', 'v1.2.3', '1.0rc1',
# '1.2.3-beta.1'. Ranges and wildcards ('^1.2', '1.x', '1.*') do not match.
$PcgRepoExactVersionRx = [regex]::new('^(?:===?|=)?\s*v?([0-9]+(?:\.[0-9]+)*(?:[-+.]?(?:a|b|c|rc|alpha|beta|pre|preview|post|dev)[0-9A-Za-z.\-+]*|[-+][0-9A-Za-z][0-9A-Za-z.\-+]*)?)\z')

# ---------------------------------------------------------------- kinds

function Get-PcgRepoManifestKind {
    # Which manifest a repository-relative path is, or $null.
    param([AllowNull()][AllowEmptyString()][string]$RelPath)
    if ([string]::IsNullOrEmpty($RelPath)) { return $null }
    $p = $RelPath.Replace('\', '/').Trim('/')
    $parts = @($p.Split('/') | Where-Object { $_.Length -gt 0 })
    if ($parts.Count -eq 0) { return $null }
    $leaf = $parts[$parts.Count - 1].ToLowerInvariant()
    $lower = @($parts | ForEach-Object { $_.ToLowerInvariant() })

    # Installed package folders: only the package's own name file counts.
    $inNode = $lower -ccontains 'node_modules'
    $inVendor = ($lower.Count -gt 0) -and ($lower -ccontains 'vendor')
    $inPy = ($lower -ccontains '.venv') -or ($lower -ccontains 'site-packages')
    $n = $lower.Count
    if ($inNode) {
        if ($leaf -ceq 'package.json') {
            if (($n -ge 3) -and ($lower[$n - 3] -ceq 'node_modules') -and (-not $lower[$n - 2].StartsWith('@'))) {
                return @{ Ecosystem = 'npm'; Kind = 'installed-name' }
            }
            if (($n -ge 4) -and ($lower[$n - 4] -ceq 'node_modules') -and $lower[$n - 3].StartsWith('@')) {
                return @{ Ecosystem = 'npm'; Kind = 'installed-name' }
            }
        }
        return $null
    }
    if (($leaf -ceq 'metadata') -and ($n -ge 2) -and $lower[$n - 2].EndsWith('.dist-info')) {
        return @{ Ecosystem = 'pypi'; Kind = 'installed-name' }
    }
    if ($inPy) { return $null }
    if ($inVendor) {
        if (($leaf -ceq 'installed.json') -and ($n -ge 3) -and ($lower[$n - 2] -ceq 'composer') -and ($lower[$n - 3] -ceq 'vendor')) {
            return @{ Ecosystem = 'composer'; Kind = 'installed-name' }
        }
        return $null
    }

    switch -CaseSensitive ($leaf) {
        'package.json'        { return @{ Ecosystem = 'npm'; Kind = 'package.json' } }
        'package-lock.json'   { return @{ Ecosystem = 'npm'; Kind = 'package-lock.json' } }
        'npm-shrinkwrap.json' { return @{ Ecosystem = 'npm'; Kind = 'package-lock.json' } }
        'yarn.lock'           { return @{ Ecosystem = 'npm'; Kind = 'yarn.lock' } }
        'pnpm-lock.yaml'      { return @{ Ecosystem = 'npm'; Kind = 'pnpm-lock.yaml' } }
        '.npmrc'              { return @{ Ecosystem = 'npm'; Kind = 'npmrc' } }
        'pyproject.toml'      { return @{ Ecosystem = 'pypi'; Kind = 'pyproject' } }
        'setup.py'            { return @{ Ecosystem = 'pypi'; Kind = 'setup.py' } }
        'setup.cfg'           { return @{ Ecosystem = 'pypi'; Kind = 'setup.cfg' } }
        'pipfile'             { return @{ Ecosystem = 'pypi'; Kind = 'Pipfile' } }
        'pipfile.lock'        { return @{ Ecosystem = 'pypi'; Kind = 'Pipfile.lock' } }
        'poetry.lock'         { return @{ Ecosystem = 'pypi'; Kind = 'poetry.lock' } }
        'pip.conf'            { return @{ Ecosystem = 'pypi'; Kind = 'pipconf' } }
        'pip.ini'             { return @{ Ecosystem = 'pypi'; Kind = 'pipconf' } }
        'composer.json'       { return @{ Ecosystem = 'composer'; Kind = 'composer.json' } }
        'composer.lock'       { return @{ Ecosystem = 'composer'; Kind = 'composer.lock' } }
    }
    if ($leaf -cmatch '^requirements.*\.txt\z') { return @{ Ecosystem = 'pypi'; Kind = 'requirements' } }
    if (($leaf -cmatch '\.txt\z') -and ($n -ge 2) -and ($lower[$n - 2] -ceq 'requirements')) {
        return @{ Ecosystem = 'pypi'; Kind = 'requirements' }
    }
    return $null
}

# ---------------------------------------------------------------- shared helpers

function New-PcgRepoDep {
    param([string]$Name, $Version, [int]$Line, $Resolved)
    $v = $null
    if (($Version -is [string]) -and ($Version.Trim().Length -gt 0)) { $v = $Version.Trim() }
    $r = $null
    if (($Resolved -is [string]) -and ($Resolved.Trim().Length -gt 0)) { $r = $Resolved.Trim() }
    return @{ Name = $Name.Trim(); Version = $v; Line = $Line; Resolved = $r }
}

function New-PcgRepoSource {
    param([string]$Url, [int]$Line, [string]$Kind, $Name)
    return @{ Url = $Url.Trim(); Line = $Line; Kind = $Kind; Name = $Name }
}

function Get-PcgRepoExactVersion {
    # Internal: the version when Spec pins exactly one release ('1.2.3',
    # '=1.2.3', '==1.2.3', 'v1.2.3'), else $null.
    param([AllowNull()]$Spec)
    if (-not ($Spec -is [string])) { return $null }
    $m = $PcgRepoExactVersionRx.Match($Spec.Trim())
    if ($m.Success) { return $m.Groups[1].Value }
    return $null
}

function Split-PcgRepoLines {
    # Internal: text -> line array (CR LF, LF or CR).
    param([string]$Text)
    return ($Text -split "\r\n|\n|\r")
}

function Get-PcgRepoNpmSpecKind {
    # Internal: for a package.json dependency value, 'skip' (workspace), 'spec'
    # (git/url/file/shorthand) or 'range' (registry version).
    param([string]$Value)
    $v = $Value.Trim()
    if ($v -cmatch '^workspace:') { return 'skip' }
    if ($v -match '^(file:|link:|portal:|exec:|patch:|git\+|git:|git@|github:|gitlab:|bitbucket:|gist:|https?:|ssh:|/|\.\.?/|~/)') { return 'spec' }
    if ($v -match '^[A-Za-z0-9][A-Za-z0-9._\-]*/[A-Za-z0-9._\-]+(#.*)?\z') { return 'spec' }
    return 'range'
}

# ---------------------------------------------------------------- JSON with line numbers

function ConvertFrom-PcgRepoJson {
    # Internal: JSON text -> tree with line numbers, without recursion.
    #   object = @{ t='o'; h=key->index; k=List[string]; v=List[object]; l=List[int] }
    #   array  = @{ t='a'; v=List[object]; l=List[int] }
    #   scalar = string (strings and numbers), $true, $false, $null
    # Lenient: input that ends early (2 MB cut) returns what was read so far.
    # Throws on malformed input.
    param([string]$Text, [switch]$Lenient)
    $rx = New-Object System.Text.RegularExpressions.Regex('"(?:[^"\\]|\\.)*"|[{}\[\]:,]|-?[0-9][0-9eE.+\-]*|true|false|null|\S')
    $m = $rx.Match($Text)
    $stack = [System.Collections.Generic.List[object]]::new()
    $root = $null
    $haveRoot = $false
    $state = 'V'       # V value, VE value or ], KE key or }, K key, C colon, N comma or close, D done
    $pendingKey = $null
    $pendingLine = 0
    $line = 1
    $nl = $Text.IndexOf([char]10)
    while ($m.Success) {
        $idx = $m.Index
        while (($nl -ge 0) -and ($nl -lt $idx)) { $line++; $nl = $Text.IndexOf([char]10, $nl + 1) }
        $tok = $m.Value
        $c = $tok[0]
        $isValue = $false
        $value = $null
        $container = $null

        if ($state -ceq 'D') { throw 'json: trailing data' }
        if (($c -ceq '"') -and (($state -ceq 'K') -or ($state -ceq 'KE'))) {
            $s = $tok.Substring(1, $tok.Length - 2)
            if ($s.IndexOf('\') -ge 0) { try { $s = [regex]::Unescape($s) } catch { } }
            $pendingKey = $s
            $pendingLine = $line
            $state = 'C'
        } elseif ($c -ceq ':') {
            if ($state -cne 'C') { throw 'json: unexpected colon' }
            $state = 'V'
        } elseif ($c -ceq ',') {
            if ($state -cne 'N') { throw 'json: unexpected comma' }
            if ($stack[$stack.Count - 1].t -ceq 'o') { $state = 'K' } else { $state = 'V' }
        } elseif (($c -ceq '}') -or ($c -ceq ']')) {
            if ($stack.Count -eq 0) { throw 'json: unexpected close' }
            $top = $stack[$stack.Count - 1]
            $want = 'o'
            if ($c -ceq ']') { $want = 'a' }
            if ($top.t -cne $want) { throw 'json: mismatched close' }
            if (-not (($state -ceq 'N') -or (($want -ceq 'o') -and ($state -ceq 'KE')) -or (($want -ceq 'a') -and ($state -ceq 'VE')))) {
                throw 'json: unexpected close'
            }
            $stack.RemoveAt($stack.Count - 1)
            if ($stack.Count -eq 0) { $state = 'D' } else { $state = 'N' }
        } else {
            if (-not (($state -ceq 'V') -or ($state -ceq 'VE'))) { throw 'json: unexpected value' }
            $isValue = $true
            if ($c -ceq '{') {
                # ::new() instead of New-Object: ~100x cheaper per call in 5.1 (measured).
                $container = @{ t = 'o'
                    h = [System.Collections.Hashtable]::new([System.StringComparer]::Ordinal)
                    k = [System.Collections.Generic.List[string]]::new()
                    v = [System.Collections.Generic.List[object]]::new()
                    l = [System.Collections.Generic.List[int]]::new() }
                $value = $container
            } elseif ($c -ceq '[') {
                $container = @{ t = 'a'
                    v = [System.Collections.Generic.List[object]]::new()
                    l = [System.Collections.Generic.List[int]]::new() }
                $value = $container
            } elseif ($c -ceq '"') {
                $s = $tok.Substring(1, $tok.Length - 2)
                if ($s.IndexOf('\') -ge 0) { try { $s = [regex]::Unescape($s) } catch { } }
                $value = $s
            } elseif ($tok -ceq 'true') { $value = $true
            } elseif ($tok -ceq 'false') { $value = $false
            } elseif ($tok -ceq 'null') { $value = $null
            } elseif ($tok -cmatch '^-?[0-9]') { $value = $tok
            } else { throw 'json: bad token' }
        }

        if ($isValue) {
            if ($stack.Count -eq 0) {
                $root = $value
                $haveRoot = $true
            } else {
                $top = $stack[$stack.Count - 1]
                if ($top.t -ceq 'o') {
                    $top.h[$pendingKey] = $top.k.Count    # last duplicate wins, as in JavaScript
                    $top.k.Add($pendingKey); $top.v.Add($value); $top.l.Add($pendingLine)
                } else {
                    $top.v.Add($value); $top.l.Add($line)
                }
            }
            if ($null -ne $container) {
                if ($stack.Count -ge 256) { throw 'json: too deep' }
                $stack.Add($container)
                if ($container.t -ceq 'o') { $state = 'KE' } else { $state = 'VE' }
            } elseif ($stack.Count -eq 0) {
                $state = 'D'
            } else {
                $state = 'N'
            }
        }
        $m = $m.NextMatch()
    }
    if (-not $haveRoot) { throw 'json: empty' }
    if (($stack.Count -gt 0) -and (-not $Lenient)) { throw 'json: unexpected end' }
    return , $root
}

function Test-PcgRepoJObject { param($Node) return (($Node -is [hashtable]) -and ($Node.t -ceq 'o')) }
function Test-PcgRepoJArray { param($Node) return (($Node -is [hashtable]) -and ($Node.t -ceq 'a')) }

function Get-PcgRepoJProp {
    # Internal: @{ Value; Line } of the last member called Name, or $null.
    param($Node, [string]$Name)
    if (-not (($Node -is [hashtable]) -and ($Node.t -ceq 'o'))) { return $null }
    $i = $Node.h[$Name]
    if ($null -eq $i) { return $null }
    return @{ Value = $Node.v[$i]; Line = $Node.l[$i] }
}

function Get-PcgRepoJValue {
    # Internal: value of member Name or $null.
    param($Node, [string]$Name)
    $p = Get-PcgRepoJProp -Node $Node -Name $Name
    if ($null -eq $p) { return $null }
    return , $p.Value
}

function Get-PcgRepoJString {
    # Internal: member Name when it is a string, else $null.
    param($Node, [string]$Name)
    $v = Get-PcgRepoJValue -Node $Node -Name $Name
    if ($v -is [string]) { return $v }
    return $null
}

# ---------------------------------------------------------------- npm

function Read-PcgRepoPackageJson {
    param($Root, $Deps, $Sources)
    if (-not (Test-PcgRepoJObject $Root)) { throw 'not an object' }
    foreach ($section in @('dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies')) {
        $obj = Get-PcgRepoJValue -Node $Root -Name $section
        if (-not (Test-PcgRepoJObject $obj)) { continue }
        for ($i = 0; $i -lt $obj.k.Count; $i++) {
            $name = $obj.k[$i]
            $line = $obj.l[$i]
            $val = $obj.v[$i]
            if ([string]::IsNullOrEmpty($name)) { continue }
            if (-not ($val -is [string])) { $Deps.Add((New-PcgRepoDep -Name $name -Version $null -Line $line -Resolved $null)); continue }
            $alias = [regex]::Match($val.Trim(), '^npm:(@?[^@]+)(?:@(.*))?\z')
            if ($alias.Success) {
                # "x": "npm:real@1.0.0" installs "real".
                $Deps.Add((New-PcgRepoDep -Name $name -Version $null -Line $line -Resolved $null))
                $Deps.Add((New-PcgRepoDep -Name $alias.Groups[1].Value -Version (Get-PcgRepoExactVersion $alias.Groups[2].Value) -Line $line -Resolved $null))
                continue
            }
            switch (Get-PcgRepoNpmSpecKind -Value $val) {
                'skip'  { }
                'spec'  {
                    $Deps.Add((New-PcgRepoDep -Name $name -Version $null -Line $line -Resolved $val))
                    $Sources.Add((New-PcgRepoSource -Url $val -Line $line -Kind 'spec' -Name $name))
                }
                default { $Deps.Add((New-PcgRepoDep -Name $name -Version (Get-PcgRepoExactVersion $val) -Line $line -Resolved $null)) }
            }
        }
    }
}

function Add-PcgRepoLockResolved {
    # Internal: one lockfile entry (name, version, resolved) into Deps/Sources.
    # Lockfiles hold thousands of entries and a function call costs ~0.2 ms
    # in 5.1, so this body calls no other function (lookups are inlined).
    param($Deps, $Sources, [string]$Name, $Entry, [int]$Line)
    $version = $null
    $i = $Entry.h['version']
    if ($null -ne $i) { $version = $Entry.v[$i] }
    $resolved = $null
    $resLine = $Line
    $i = $Entry.h['resolved']
    if ($null -ne $i) {
        $rv = $Entry.v[$i]
        if (($rv -is [string]) -and ($rv.Length -gt 0)) { $resolved = $rv; $resLine = $Entry.l[$i] }
    }
    $ver = $null
    if ($version -is [string]) {
        $mv = $PcgRepoExactVersionRx.Match($version.Trim())
        if ($mv.Success) {
            $ver = $mv.Groups[1].Value
        } elseif (($null -eq $resolved) -and ($version -match '^(git|https?|file|github):|^git\+')) {
            # lockfile v1 keeps non-registry sources in "version".
            $resolved = $version
            $resLine = $Line
        }
    }
    $Deps.Add(@{ Name = $Name.Trim(); Version = $ver; Line = $Line; Resolved = $resolved })
    if ($null -ne $resolved) {
        $Sources.Add(@{ Url = $resolved.Trim(); Line = $resLine; Kind = 'resolved'; Name = $Name })
    }
}

function Read-PcgRepoPackageLock {
    param($Root, $Deps, $Sources)
    if (-not (Test-PcgRepoJObject $Root)) { throw 'not an object' }
    $packages = Get-PcgRepoJValue -Node $Root -Name 'packages'
    if (Test-PcgRepoJObject $packages) {
        for ($i = 0; $i -lt $packages.k.Count; $i++) {
            $key = $packages.k[$i]
            $entry = $packages.v[$i]
            $at = $key.LastIndexOf('node_modules/')
            if ($at -lt 0) { continue }
            $name = $key.Substring($at + 13)
            if ($name.Length -eq 0) { continue }
            if (-not (($entry -is [hashtable]) -and ($entry.t -ceq 'o'))) { continue }
            $j = $entry.h['link']
            if (($null -ne $j) -and ($entry.v[$j] -eq $true)) { continue }
            $own = $null
            $j = $entry.h['name']
            if ($null -ne $j) { $own = $entry.v[$j] }
            if (($own -is [string]) -and ($own.Length -gt 0) -and ($own -cne $name)) {
                # aliased install: the folder name differs from the real package.
                Add-PcgRepoLockResolved -Deps $Deps -Sources $Sources -Name $own -Entry $entry -Line $packages.l[$i]
            }
            Add-PcgRepoLockResolved -Deps $Deps -Sources $Sources -Name $name -Entry $entry -Line $packages.l[$i]
        }
        return
    }
    # lockfile v1: nested "dependencies"
    $queue = [System.Collections.Generic.Queue[object]]::new()
    $top = Get-PcgRepoJValue -Node $Root -Name 'dependencies'
    if (Test-PcgRepoJObject $top) { $queue.Enqueue($top) }
    $guard = 0
    while ($queue.Count -gt 0) {
        $guard++
        if ($guard -gt 200000) { break }
        $obj = $queue.Dequeue()
        for ($i = 0; $i -lt $obj.k.Count; $i++) {
            $entry = $obj.v[$i]
            if (-not (($entry -is [hashtable]) -and ($entry.t -ceq 'o'))) { continue }
            Add-PcgRepoLockResolved -Deps $Deps -Sources $Sources -Name $obj.k[$i] -Entry $entry -Line $obj.l[$i]
            $j = $entry.h['dependencies']
            if ($null -ne $j) {
                $sub = $entry.v[$j]
                if (($sub -is [hashtable]) -and ($sub.t -ceq 'o')) { $queue.Enqueue($sub) }
            }
        }
    }
}

function Get-PcgRepoYarnSpecName {
    # Internal: "name@range" / "@scope/name@npm:range" -> name.
    param([string]$Spec)
    $s = $Spec.Trim().Trim('"').Trim("'")
    $at = $s.IndexOf('@', 1)
    if ($at -le 0) { return $s }
    return $s.Substring(0, $at)
}

function Read-PcgRepoYarnLock {
    param([string]$Text, $Deps, $Sources)
    $lines = Split-PcgRepoLines $Text
    $cur = $null
    $entries = [System.Collections.Generic.List[object]]::new()
    for ($i = 0; $i -lt $lines.Count; $i++) {
        $raw = $lines[$i]
        if ($raw.Trim().Length -eq 0) { continue }
        if ($raw.TrimStart().StartsWith('#')) { continue }
        $indent = $raw.Length - $raw.TrimStart().Length
        if ($indent -eq 0) {
            $cur = $null
            $h = $raw.TrimEnd()
            if (-not $h.EndsWith(':')) { continue }
            $h = $h.Substring(0, $h.Length - 1)
            $first = $h.Split(',')[0]
            $name = Get-PcgRepoYarnSpecName -Spec $first
            if (($name.Length -eq 0) -or ($name -ceq '__metadata')) { continue }
            $cur = @{ Name = $name; Line = ($i + 1); Version = $null; Resolved = $null; ResLine = 0; Berry = $false; Skip = $false; Indent = -1 }
            $entries.Add($cur)
            continue
        }
        if ($null -eq $cur) { continue }
        if ($cur.Indent -lt 0) { $cur.Indent = $indent }
        if ($indent -ne $cur.Indent) { continue }
        $t = $raw.Trim()
        $m = [regex]::Match($t, '^"?version"?:?\s+"?([^"\s]+)"?\s*\z')
        if ($m.Success) { $cur.Version = $m.Groups[1].Value; continue }
        $m = [regex]::Match($t, '^"?resolved"?:?\s+"?([^"\s]+)"?\s*\z')
        if ($m.Success) { $cur.Resolved = $m.Groups[1].Value; $cur.ResLine = $i + 1; continue }
        $m = [regex]::Match($t, '^"?resolution"?:\s+"?([^"]+?)"?\s*\z')
        if ($m.Success) {
            $cur.Berry = $true
            $res = $m.Groups[1].Value
            $at = $res.IndexOf('@', 1)
            $proto = ''
            if ($at -gt 0) { $proto = $res.Substring($at + 1) }
            if ($proto -cmatch '^npm:') { continue }
            if ($proto -cmatch '^(workspace:|patch:)') { $cur.Skip = ($proto -cmatch '^workspace:'); continue }
            if ($proto.Length -gt 0) { $cur.Resolved = $proto; $cur.ResLine = $i + 1 }
        }
    }
    foreach ($e in $entries) {
        if ($e.Skip) { continue }
        $Deps.Add((New-PcgRepoDep -Name $e.Name -Version (Get-PcgRepoExactVersion $e.Version) -Line $e.Line -Resolved $e.Resolved))
        if ($null -ne $e.Resolved) {
            $Sources.Add((New-PcgRepoSource -Url $e.Resolved -Line $e.ResLine -Kind 'resolved' -Name $e.Name))
        }
    }
}

function Read-PcgRepoPnpmLock {
    param([string]$Text, $Deps, $Sources)
    $lines = Split-PcgRepoLines $Text
    $inPackages = $false
    $cur = $null
    $entries = [System.Collections.Generic.List[object]]::new()
    for ($i = 0; $i -lt $lines.Count; $i++) {
        $raw = $lines[$i]
        if ($raw.Trim().Length -eq 0) { continue }
        if ($raw.TrimStart().StartsWith('#')) { continue }
        $indent = $raw.Length - $raw.TrimStart().Length
        if ($indent -eq 0) {
            $inPackages = ($raw.TrimEnd() -ceq 'packages:')
            $cur = $null
            continue
        }
        if (-not $inPackages) { continue }
        $t = $raw.Trim()
        if ($indent -eq 2) {
            $cur = $null
            if (-not $t.EndsWith(':')) { continue }
            $key = $t.Substring(0, $t.Length - 1).Trim().Trim("'").Trim('"')
            if ($key.StartsWith('/')) { $key = $key.Substring(1) }
            $name = $null; $ver = $null
            $m = [regex]::Match($key, '^(@[^/@]+/[^@/]+|[^@/][^@/]*)@([^(]+)')
            if ($m.Success) {
                $name = $m.Groups[1].Value; $ver = $m.Groups[2].Value
            } else {
                $m = [regex]::Match($key, '^(@[^/]+/[^/]+|[^/@]+)/([^/_]+)(_.*)?\z')
                if ($m.Success) { $name = $m.Groups[1].Value; $ver = $m.Groups[2].Value }
            }
            if (($null -ne $name) -and ($name.Contains('.')) -and ($name -match '^[^@][^/]*\.[a-z]{2,}$') -and ($key.Split('/').Count -gt 2)) {
                $name = $null    # host-looking key of a tarball/git dependency
            }
            $cur = @{ Name = $name; Version = $ver; Line = ($i + 1); Tarball = $null; TarLine = 0; Repo = $null; RepoLine = 0 }
            $entries.Add($cur)
            continue
        }
        if ($null -eq $cur) { continue }
        $m = [regex]::Match($t, '(?:^|[{,\s])tarball:\s*["'']?([^,}\s"'']+)')
        if ($m.Success) { $cur.Tarball = $m.Groups[1].Value; $cur.TarLine = $i + 1 }
        $m = [regex]::Match($t, '(?:^|[{,\s])repo:\s*["'']?([^,}\s"'']+)')
        if ($m.Success) { $cur.Repo = $m.Groups[1].Value; $cur.RepoLine = $i + 1 }
        if ($indent -eq 4) {
            $m = [regex]::Match($t, '^name:\s*["'']?([^"''\s]+)')
            if ($m.Success) { $cur.Name = $m.Groups[1].Value }
            $m = [regex]::Match($t, '^version:\s*["'']?([^"''\s]+)')
            if ($m.Success) { $cur.Version = $m.Groups[1].Value }
        }
    }
    foreach ($e in $entries) {
        $resolved = $e.Tarball
        if ($null -eq $resolved) { $resolved = $e.Repo }
        if (-not [string]::IsNullOrEmpty($e.Name)) {
            $Deps.Add((New-PcgRepoDep -Name $e.Name -Version (Get-PcgRepoExactVersion $e.Version) -Line $e.Line -Resolved $resolved))
        }
        if ($null -ne $e.Tarball) { $Sources.Add((New-PcgRepoSource -Url $e.Tarball -Line $e.TarLine -Kind 'resolved' -Name $e.Name)) }
        if ($null -ne $e.Repo) { $Sources.Add((New-PcgRepoSource -Url $e.Repo -Line $e.RepoLine -Kind 'git' -Name $e.Name)) }
    }
}

function Read-PcgRepoNpmrc {
    param([string]$Text, $Sources)
    $lines = Split-PcgRepoLines $Text
    for ($i = 0; $i -lt $lines.Count; $i++) {
        $t = $lines[$i].Trim()
        if (($t.Length -eq 0) -or $t.StartsWith('#') -or $t.StartsWith(';')) { continue }
        # Only registry keys are read; nothing else (tokens) is ever kept.
        $m = [regex]::Match($t, '^((?:@[^:=\s]+:)?registry)\s*=\s*(.+)\z')
        if ($m.Success) {
            $Sources.Add((New-PcgRepoSource -Url $m.Groups[2].Value.Trim().Trim('"') -Line ($i + 1) -Kind 'registry' -Name $null))
        }
    }
}

# ---------------------------------------------------------------- Python

function Get-PcgRepoPep508 {
    # Internal: one PEP 508 requirement string -> @{ Name; Version; Url } or $null.
    # The name is everything up to the first separator, so non-ASCII names are
    # kept for R-DEP-03.
    param([string]$Text)
    $s = $Text.Trim()
    if ($s.Length -eq 0) { return $null }
    $m = [regex]::Match($s, '^([^\s<>=!~;@\[\(,]+)\s*(\[[^\]]*\])?\s*(.*)\z')
    if (-not $m.Success) { return $null }
    $name = $m.Groups[1].Value
    $rest = $m.Groups[3].Value
    $semi = $rest.IndexOf(';')
    $url = $null
    $at = [regex]::Match($rest, '^@\s*(\S+)')
    if ($at.Success) {
        $url = $at.Groups[1].Value
        $rest = ''
    } elseif ($semi -ge 0) {
        $rest = $rest.Substring(0, $semi)
    }
    $rest = $rest.Trim().Trim('(', ')').Trim()
    $ver = $null
    $pin = [regex]::Match($rest, '^===?\s*([^\s,;*]+)\z')
    if ($pin.Success) { $ver = $pin.Groups[1].Value }
    return @{ Name = $name; Version = $ver; Url = $url }
}

function Get-PcgRepoEggName {
    # Internal: #egg=<name> from a VCS/URL requirement, or $null.
    param([string]$Url)
    $m = [regex]::Match($Url, '[#&]egg=([^&#\s]+)')
    if ($m.Success) { return $m.Groups[1].Value }
    return $null
}

function Read-PcgRepoRequirements {
    param([string]$Text, $Deps, $Sources)
    $lines = Split-PcgRepoLines $Text
    $i = 0
    while ($i -lt $lines.Count) {
        $lineNo = $i + 1
        $t = $lines[$i]
        $i++
        while ($t.EndsWith('\') -and ($i -lt $lines.Count)) {
            $t = $t.Substring(0, $t.Length - 1) + ' ' + $lines[$i]
            $i++
        }
        $t = [regex]::Replace($t, '(^|\s)#.*\z', '')
        $t = $t.Trim()
        if ($t.Length -eq 0) { continue }
        $m = [regex]::Match($t, '^(-i|--index-url|--extra-index-url)(?:\s*=\s*|\s+)(\S+)')
        if ($m.Success) {
            $Sources.Add((New-PcgRepoSource -Url $m.Groups[2].Value -Line $lineNo -Kind 'registry' -Name $null))
            continue
        }
        $m = [regex]::Match($t, '^(-e|--editable)(?:\s*=\s*|\s+)(\S+)')
        if ($m.Success) {
            $target = $m.Groups[2].Value
            if ($target -match '://|^[a-z]+\+') {
                $egg = Get-PcgRepoEggName $target
                if ($null -ne $egg) { $Deps.Add((New-PcgRepoDep -Name $egg -Version $null -Line $lineNo -Resolved $target)) }
                $Sources.Add((New-PcgRepoSource -Url $target -Line $lineNo -Kind 'spec' -Name $egg))
            }
            continue
        }
        if ($t.StartsWith('-')) { continue }
        $t = [regex]::Replace($t, '\s--\S.*\z', '')    # per-requirement options (--hash ...)
        if ($t -match '^(git\+|hg\+|svn\+|bzr\+|https?://|ftp://|file:)') {
            $url = ($t -split '\s+')[0]
            $egg = Get-PcgRepoEggName $url
            if ($null -ne $egg) { $Deps.Add((New-PcgRepoDep -Name $egg -Version $null -Line $lineNo -Resolved $url)) }
            $Sources.Add((New-PcgRepoSource -Url $url -Line $lineNo -Kind 'spec' -Name $egg))
            continue
        }
        if ($t -match '^(\.|/|~|[A-Za-z]:[\\/])') { continue }    # local path
        $req = Get-PcgRepoPep508 $t
        if ($null -eq $req) { continue }
        $Deps.Add((New-PcgRepoDep -Name $req.Name -Version $req.Version -Line $lineNo -Resolved $req.Url))
        if ($null -ne $req.Url) { $Sources.Add((New-PcgRepoSource -Url $req.Url -Line $lineNo -Kind 'spec' -Name $req.Name)) }
    }
}

function Get-PcgRepoTomlStrings {
    # Internal: every TOML string literal on one line (comments cut) as
    # @( @{ Text; } ) in order. Also returns whether a ']' closed the array.
    param([string]$Line)
    $out = @()
    $closed = $false
    foreach ($m in [regex]::Matches($Line, '"((?:[^"\\]|\\.)*)"|''([^'']*)''|#|\]')) {
        $v = $m.Value
        if ($v -ceq '#') { break }
        if ($v -ceq ']') { $closed = $true; break }
        if ($v.StartsWith('"')) {
            $s = $m.Groups[1].Value
            if ($s.IndexOf('\') -ge 0) { try { $s = [regex]::Unescape($s) } catch { } }
            $out += $s
        } else {
            $out += $m.Groups[2].Value
        }
    }
    return @{ Strings = $out; Closed = $closed }
}

function Read-PcgRepoTomlDocument {
    # Internal: a forgiving line reader for the TOML used by pyproject.toml,
    # Pipfile and poetry.lock. Calls OnKey for each key = value line and
    # OnArrayItem for every string inside a (possibly multi-line) array.
    #   OnTable    { param($Header, $Line, $IsArrayTable) }
    #   OnKey      { param($Table, $Key, $Value, $Line) }       Value = raw text after '='
    #   OnArrayItem{ param($Table, $Key, $Item, $Line) }
    param([string]$Text, [scriptblock]$OnTable, [scriptblock]$OnKey, [scriptblock]$OnArrayItem)
    $lines = Split-PcgRepoLines $Text
    $table = ''
    $i = 0
    while ($i -lt $lines.Count) {
        $raw = $lines[$i]
        $lineNo = $i + 1
        $i++
        $t = $raw.Trim()
        if (($t.Length -eq 0) -or $t.StartsWith('#')) { continue }
        $h = [regex]::Match($t, '^(\[\[?)\s*([^\]]+?)\s*\]\]?\s*(#.*)?\z')
        if ($h.Success) {
            $table = ([regex]::Replace($h.Groups[2].Value, '\s*\.\s*', '.')).Replace('"', '').Replace("'", '')
            if ($null -ne $OnTable) { & $OnTable $table $lineNo ($h.Groups[1].Value -ceq '[[') }
            continue
        }
        $kv = [regex]::Match($t, '^("(?:[^"\\]|\\.)*"|''[^'']*''|[A-Za-z0-9_\-\.]+)\s*=\s*(.*)\z')
        if (-not $kv.Success) { continue }
        $key = $kv.Groups[1].Value
        if ($key.StartsWith('"') -or $key.StartsWith("'")) { $key = $key.Substring(1, $key.Length - 2) }
        $val = $kv.Groups[2].Value
        if ($val.StartsWith('"""') -or $val.StartsWith("'''")) {
            # multi-line string: skip to its end
            $q = $val.Substring(0, 3)
            if ($val.Substring(3).IndexOf($q) -lt 0) {
                while ($i -lt $lines.Count) { $l2 = $lines[$i]; $i++; if ($l2.IndexOf($q) -ge 0) { break } }
            }
            continue
        }
        if ($val.StartsWith('[')) {
            $r = Get-PcgRepoTomlStrings -Line $val.Substring(1)
            if ($null -ne $OnArrayItem) { foreach ($s in $r.Strings) { & $OnArrayItem $table $key $s $lineNo } }
            $guard = 0
            while ((-not $r.Closed) -and ($i -lt $lines.Count) -and ($guard -lt 100000)) {
                $guard++
                $l2 = $lines[$i]
                $n2 = $i + 1
                $i++
                $r = Get-PcgRepoTomlStrings -Line $l2
                if ($null -ne $OnArrayItem) { foreach ($s in $r.Strings) { & $OnArrayItem $table $key $s $n2 } }
            }
            continue
        }
        if ($null -ne $OnKey) { & $OnKey $table $key $val $lineNo }
    }
}

function Get-PcgRepoTomlScalar {
    # Internal: the string value of a TOML 'key = "x"' right side, or $null.
    param([string]$Value)
    $m = [regex]::Match($Value.Trim(), '^"((?:[^"\\]|\\.)*)"|^''([^'']*)''')
    if (-not $m.Success) { return $null }
    if ($m.Groups[1].Success -and ($m.Value.StartsWith('"'))) { return $m.Groups[1].Value }
    return $m.Groups[2].Value
}

function Get-PcgRepoInlineField {
    # Internal: field Name of a TOML inline table text '{ a = "x", b = "y" }'.
    param([string]$Value, [string]$Name)
    $m = [regex]::Match($Value, '(?:^|[{,\s])' + [regex]::Escape($Name) + '\s*=\s*(?:"((?:[^"\\]|\\.)*)"|''([^'']*)'')')
    if (-not $m.Success) { return $null }
    if ($m.Groups[1].Success) { return $m.Groups[1].Value }
    return $m.Groups[2].Value
}

function Add-PcgRepoTomlDep {
    # Internal: a Poetry/Pipfile style 'name = <value>' dependency.
    param($Deps, $Sources, [string]$Name, [string]$Value, [int]$Line)
    $v = $Value.Trim()
    if ($v.StartsWith('{')) {
        $ver = Get-PcgRepoExactVersion (Get-PcgRepoInlineField $v 'version')
        $res = $null
        foreach ($f in @('git', 'url', 'file')) {
            $u = Get-PcgRepoInlineField $v $f
            if ($null -ne $u) {
                if ($f -ceq 'git' -and ($u -notmatch '^git\+')) { $u = 'git+' + $u }
                $res = $u
                break
            }
        }
        $Deps.Add((New-PcgRepoDep -Name $Name -Version $ver -Line $Line -Resolved $res))
        if ($null -ne $res) { $Sources.Add((New-PcgRepoSource -Url $res -Line $Line -Kind 'spec' -Name $Name)) }
        return
    }
    $s = Get-PcgRepoTomlScalar $v
    $Deps.Add((New-PcgRepoDep -Name $Name -Version (Get-PcgRepoExactVersion $s) -Line $Line -Resolved $null))
}

function Read-PcgRepoPyproject {
    param([string]$Text, $Deps, $Sources)
    $ctx = @{ SubDep = $null; SubLine = 0; SubRes = $null; SubVer = $null; Source = $false }
    $flush = {
        if ($null -ne $ctx.SubDep) {
            $Deps.Add((New-PcgRepoDep -Name $ctx.SubDep -Version $ctx.SubVer -Line $ctx.SubLine -Resolved $ctx.SubRes))
            if ($null -ne $ctx.SubRes) { $Sources.Add((New-PcgRepoSource -Url $ctx.SubRes -Line $ctx.SubLine -Kind 'spec' -Name $ctx.SubDep)) }
            $ctx.SubDep = $null
        }
    }
    $isPoetryDeps = {
        param($T)
        return (($T -ceq 'tool.poetry.dependencies') -or ($T -ceq 'tool.poetry.dev-dependencies') -or ($T -cmatch '^tool\.poetry\.group\.[^.]+\.dependencies\z'))
    }
    $onTable = {
        param($Header, $Line, $IsArray)
        & $flush
        $ctx.Source = ($IsArray -and ($Header -ceq 'tool.poetry.source'))
        $m = [regex]::Match($Header, '^(tool\.poetry\.dependencies|tool\.poetry\.dev-dependencies|tool\.poetry\.group\.[^.]+\.dependencies)\.(.+)\z')
        if ($m.Success -and ($m.Groups[2].Value -cne 'python')) {
            $ctx.SubDep = $m.Groups[2].Value; $ctx.SubLine = $Line; $ctx.SubRes = $null; $ctx.SubVer = $null
        }
    }
    $onKey = {
        param($Table, $Key, $Value, $Line)
        if ($ctx.Source -and ($Key -ceq 'url')) {
            $u = Get-PcgRepoTomlScalar $Value
            if ($null -ne $u) { $Sources.Add((New-PcgRepoSource -Url $u -Line $Line -Kind 'registry' -Name $null)) }
            return
        }
        if ($null -ne $ctx.SubDep) {
            $s = Get-PcgRepoTomlScalar $Value
            if ($Key -ceq 'version') { $ctx.SubVer = Get-PcgRepoExactVersion $s }
            elseif ((@('git', 'url', 'file') -ccontains $Key) -and ($null -ne $s)) {
                if (($Key -ceq 'git') -and ($s -notmatch '^git\+')) { $s = 'git+' + $s }
                $ctx.SubRes = $s
            }
            return
        }
        if ((& $isPoetryDeps $Table) -and ($Key -cne 'python')) {
            Add-PcgRepoTomlDep -Deps $Deps -Sources $Sources -Name $Key -Value $Value -Line $Line
        }
    }
    $onItem = {
        param($Table, $Key, $Item, $Line)
        $take = (($Table -ceq 'project') -and ($Key -ceq 'dependencies')) -or
                ($Table -ceq 'project.optional-dependencies') -or
                (($Table -ceq 'build-system') -and ($Key -ceq 'requires')) -or
                ($Table -ceq 'dependency-groups')
        if (-not $take) { return }
        $req = Get-PcgRepoPep508 $Item
        if ($null -eq $req) { return }
        $Deps.Add((New-PcgRepoDep -Name $req.Name -Version $req.Version -Line $Line -Resolved $req.Url))
        if ($null -ne $req.Url) { $Sources.Add((New-PcgRepoSource -Url $req.Url -Line $Line -Kind 'spec' -Name $req.Name)) }
    }
    Read-PcgRepoTomlDocument -Text $Text -OnTable $onTable -OnKey $onKey -OnArrayItem $onItem
    & $flush
}

# ---------------------------------------------------------------- setup.py / setup.cfg
#
# setup.py is never run and Python is never called: the text is scanned for the
# keywords install_requires, setup_requires and extras_require, and the quoted
# strings of the list / tuple / dict written right after them are read as PEP 508
# requirements. Comments and strings are skipped as whole tokens, so a keyword
# inside them does not count. A value that is not a literal bracket
# (install_requires=REQS, a function call) or that is a comprehension is dynamic:
# nothing is judged and nothing is reported as an error.

# Tokens that matter outside a value: string literals and comments (skipped as
# a whole) and the three keywords.
$PcgRepoSetupPyOuterRx = [regex]::new('"""[\s\S]*?"""|''''''[\s\S]*?''''''|"(?:[^"\\\r\n]|\\[\s\S])*"|''(?:[^''\\\r\n]|\\[\s\S])*''|#[^\r\n]*|(?<![A-Za-z0-9_])(?:install_requires|setup_requires|extras_require)(?![A-Za-z0-9_])')
# Tokens inside a value (anchored with \G). Leading blanks, comments and line
# continuations are skipped inside the match (one character per repeat, so there
# is no nested quantifier to backtrack on). Groups: 1 string, 2 word, 3 opening
# bracket, 4 closing bracket, 5 colon, 6 comma, 7 anything else.
$PcgRepoSetupPyTokRx = [regex]::new('\G(?:[ \t\r\n]|#[^\r\n]*|\\(?:\r\n|\n|\r))*(?:("""[\s\S]*?"""|''''''[\s\S]*?''''''|"(?:[^"\\\r\n]|\\[\s\S])*"|''(?:[^''\\\r\n]|\\[\s\S])*'')|([A-Za-z_][A-Za-z0-9_]*)|([\[({])|([\])}])|(:)|(,)|([^\s\[\](){}:,"''#\\A-Za-z_]+|[\s\S]))')
$PcgRepoSetupPyKeyColonRx = [regex]::new('\G(?:[ \t\r\n]|#[^\r\n]*|\\(?:\r\n|\n|\r))*:')
$PcgRepoSetupPyAssignRx = [regex]::new('\G[ \t]*=(?!=)')
$PcgRepoSetupPyKeywords = @('install_requires', 'setup_requires', 'extras_require')
# Words after which '(' or '[' opens a tuple / list, not a call or an index.
$PcgRepoSetupPyOperatorWords = @('in', 'and', 'or', 'not', 'if', 'else', 'is', 'lambda', 'return', 'yield', 'await')

function Get-PcgRepoLineAt {
    # Internal: 1-based line number of a text offset. Ends = sorted int[] of the
    # offsets where each line break ends (CR LF, LF or CR).
    param([int[]]$Ends, [int]$Pos)
    $i = [Array]::BinarySearch($Ends, $Pos)
    if ($i -ge 0) { return ($i + 2) }
    return ((-bnot $i) + 1)
}

function Get-PcgRepoSetupPyGroup {
    # Internal: the string literals of the list / tuple / dict that starts at Pos
    # (just after 'keyword =' or '"keyword":').
    #   -> @{ Items = @( @{ Text; Pos } ); End = <offset after the group> }
    # Items is empty when the value is not a literal bracket or is dynamic.
    # Strings directly inside a list / tuple / set count. Inside a dict, a string
    # followed by ':' is a key (an extras name) and is skipped; other strings are
    # values. Strings inside a call or an index never count.
    param([string]$Text, [int]$Pos)
    $rx = $PcgRepoSetupPyTokRx
    $items = New-Object 'System.Collections.Generic.List[object]'
    $stack = New-Object 'System.Collections.Generic.List[string]'
    $prev = 'op'
    $dynamic = $false
    $started = $false
    $cur = $Pos
    $n = $Text.Length
    while ($cur -lt $n) {
        $m = $rx.Match($Text, $cur)
        if (-not $m.Success) { break }
        $cur = $m.Index + $m.Length
        $gs = $m.Groups[1]
        $gw = $m.Groups[2]
        $go = $m.Groups[3]
        if ((-not $started) -and (-not $go.Success)) { return @{ Items = @(); End = $m.Index } }
        $started = $true
        if ($go.Success) {
            $ch = $go.Value
            if ($ch -ceq '{') { $kind = 'dict' }
            elseif ($ch -ceq '[') { if (($prev -ceq 'id') -or ($prev -ceq 'close') -or ($prev -ceq 'val')) { $kind = 'call' } else { $kind = 'list' } }
            else { if (($prev -ceq 'id') -or ($prev -ceq 'close')) { $kind = 'call' } else { $kind = 'tuple' } }
            $stack.Add($kind)
            $prev = 'op'
        } elseif ($gs.Success) {
            $top = $stack[$stack.Count - 1]
            $take = ($top -ceq 'list') -or ($top -ceq 'tuple')
            if ($top -ceq 'dict') { $take = (-not $PcgRepoSetupPyKeyColonRx.Match($Text, $cur).Success) }
            if ($take) {
                $v = $gs.Value
                $at = $gs.Index
                if (($v.Length -ge 6) -and ($v.StartsWith('"""') -or $v.StartsWith("'''"))) { $s = $v.Substring(3, $v.Length - 6) }
                else { $s = $v.Substring(1, $v.Length - 2) }
                # An f-string with a replacement field is not a literal name.
                $fstr = $false
                if (($at -ge 1) -and ($s.IndexOf('{') -ge 0)) {
                    $c1 = $Text[$at - 1]
                    $c2 = [char]0
                    if ($at -ge 2) { $c2 = $Text[$at - 2] }
                    if (($c1 -ceq 'f') -or ($c1 -ceq 'F') -or ((($c2 -ceq 'f') -or ($c2 -ceq 'F')) -and (($c1 -ceq 'r') -or ($c1 -ceq 'R')))) { $fstr = $true }
                }
                if (-not $fstr) {
                    if ($s.IndexOf('\') -ge 0) { try { $s = [regex]::Unescape($s) } catch { } }
                    $items.Add(@{ Text = $s; Pos = $at })
                }
            }
            $prev = 'val'
        } elseif ($m.Groups[4].Success) {
            if ($stack.Count -gt 0) { $stack.RemoveAt($stack.Count - 1) }
            if ($stack.Count -eq 0) { break }
            $prev = 'close'
        } elseif ($gw.Success) {
            $w = $gw.Value
            if (($w -ceq 'for') -and ($stack.Count -gt 0)) {
                $top = $stack[$stack.Count - 1]
                if (($top -ceq 'list') -or ($top -ceq 'tuple') -or ($top -ceq 'dict')) { $dynamic = $true }
            }
            if ($PcgRepoSetupPyOperatorWords -ccontains $w) { $prev = 'op' } else { $prev = 'id' }
        } else {
            $prev = 'op'
        }
    }
    if ($dynamic) { return @{ Items = @(); End = $cur } }
    return @{ Items = $items.ToArray(); End = $cur }
}

function Add-PcgRepoSetupRequirement {
    # Internal: one requirement string of setup.py / setup.cfg -> Deps / Sources,
    # in the same form as requirements.txt and pyproject.toml.
    param($Deps, $Sources, [string]$Text, [int]$Line)
    $t = $Text.Trim()
    if ($t.Length -eq 0) { return }
    if ($t -match '^(\.|/|~|[A-Za-z]:[\\/])') { return }                 # local path
    if ($t -match '^(git\+|hg\+|svn\+|bzr\+|https?://|ftp://|file:)') { return }   # not a requirement string
    $req = Get-PcgRepoPep508 $t
    if ($null -eq $req) { return }
    $Deps.Add((New-PcgRepoDep -Name $req.Name -Version $req.Version -Line $Line -Resolved $req.Url))
    if ($null -ne $req.Url) { $Sources.Add((New-PcgRepoSource -Url $req.Url -Line $Line -Kind 'spec' -Name $req.Name)) }
}

function Read-PcgRepoSetupPy {
    param([string]$Text, $Deps, $Sources)
    $quick = $false
    foreach ($k in $PcgRepoSetupPyKeywords) { if ($Text.IndexOf($k, [StringComparison]::Ordinal) -ge 0) { $quick = $true; break } }
    if (-not $quick) { return }
    $ends = $null
    $pos = 0
    $n = $Text.Length
    while ($pos -lt $n) {
        $m = $PcgRepoSetupPyOuterRx.Match($Text, $pos)
        if (-not $m.Success) { break }
        $pos = $m.Index + $m.Length
        $v = $m.Value
        if ($v.StartsWith('#')) { continue }
        $start = -1
        if ($v.StartsWith('"') -or $v.StartsWith("'")) {
            # A quoted dict key: {"install_requires": [...]}
            if (($v.Length -ge 3) -and ($PcgRepoSetupPyKeywords -ccontains $v.Substring(1, $v.Length - 2))) {
                $c = $PcgRepoSetupPyKeyColonRx.Match($Text, $pos)
                if ($c.Success) { $start = $c.Index + $c.Length }
            }
        } else {
            $c = $PcgRepoSetupPyAssignRx.Match($Text, $pos)
            if ($c.Success) { $start = $c.Index + $c.Length }
        }
        if ($start -lt 0) { continue }
        $g = Get-PcgRepoSetupPyGroup -Text $Text -Pos $start
        if ($g.End -gt $pos) { $pos = $g.End }
        if ($g.Items.Count -eq 0) { continue }
        if ($null -eq $ends) {
            $list = New-Object 'System.Collections.Generic.List[int]'
            foreach ($b in [regex]::Matches($Text, '\r\n|\n|\r')) { $list.Add($b.Index + $b.Length) }
            $ends = $list.ToArray()
        }
        foreach ($it in $g.Items) {
            Add-PcgRepoSetupRequirement -Deps $Deps -Sources $Sources -Text $it.Text -Line (Get-PcgRepoLineAt -Ends $ends -Pos $it.Pos)
        }
    }
}

function Add-PcgRepoSetupCfgValue {
    # Internal: the requirement lines of one setup.cfg key. Like setuptools, a
    # value that continues on later lines is one requirement per line; a value on
    # one line is split at commas. 'file:' and 'attr:' values are not names.
    param($Deps, $Sources, $Key)
    if (($null -eq $Key) -or (-not $Key.Wanted)) { return }
    $pieces = New-Object 'System.Collections.Generic.List[object]'
    if ($Key.Cont.Count -gt 0) {
        if ($Key.Inline.Length -gt 0) { $pieces.Add(@{ Text = $Key.Inline; Line = $Key.Line }) }
        foreach ($c in $Key.Cont) { $pieces.Add($c) }
    } else {
        foreach ($part in $Key.Inline.Split(',')) { $pieces.Add(@{ Text = $part; Line = $Key.Line }) }
    }
    foreach ($p in $pieces) {
        $t = [regex]::Replace([string]$p.Text, '\s#.*\z', '').Trim()
        if ($t.Length -eq 0) { continue }
        if ($t -match '^(?i:file|attr)\s*:') { continue }
        Add-PcgRepoSetupRequirement -Deps $Deps -Sources $Sources -Text $t -Line $p.Line
    }
}

function Read-PcgRepoSetupCfg {
    # [options] install_requires / setup_requires and every key of
    # [options.extras_require] (INI layout: indented lines continue the value).
    param([string]$Text, $Deps, $Sources)
    $lines = Split-PcgRepoLines $Text
    $section = ''
    $key = $null
    $keyIndent = 0
    for ($i = 0; $i -lt $lines.Count; $i++) {
        $raw = $lines[$i]
        $t = $raw.Trim()
        if ($t.Length -eq 0) { continue }
        if ($t.StartsWith('#') -or $t.StartsWith(';')) { continue }
        $indent = $raw.Length - $raw.TrimStart().Length
        if (($null -ne $key) -and ($indent -gt $keyIndent)) {
            $key.Cont.Add(@{ Text = $t; Line = ($i + 1) })
            continue
        }
        Add-PcgRepoSetupCfgValue -Deps $Deps -Sources $Sources -Key $key
        $key = $null
        $h = [regex]::Match($t, '^\[([^\]]+)\]')
        if ($h.Success) { $section = $h.Groups[1].Value.Trim(); continue }
        $kv = [regex]::Match($t, '^([^=:\s][^=:]*?)\s*[=:]\s*(.*)\z')
        if (-not $kv.Success) { continue }
        $name = $kv.Groups[1].Value.Trim().ToLowerInvariant().Replace('-', '_')
        $wanted = (($section -ceq 'options') -and (($name -ceq 'install_requires') -or ($name -ceq 'setup_requires'))) -or ($section -ceq 'options.extras_require')
        $key = @{ Wanted = $wanted; Inline = $kv.Groups[2].Value.Trim(); Line = ($i + 1); Cont = (New-Object 'System.Collections.Generic.List[object]') }
        $keyIndent = $indent
    }
    Add-PcgRepoSetupCfgValue -Deps $Deps -Sources $Sources -Key $key
}

function Read-PcgRepoPipfile {
    param([string]$Text, $Deps, $Sources)
    $ctx = @{ Source = $false }
    $onTable = {
        param($Header, $Line, $IsArray)
        $ctx.Source = ($IsArray -and ($Header -ceq 'source'))
    }
    $onKey = {
        param($Table, $Key, $Value, $Line)
        if ($ctx.Source) {
            if ($Key -ceq 'url') {
                $u = Get-PcgRepoTomlScalar $Value
                if ($null -ne $u) { $Sources.Add((New-PcgRepoSource -Url $u -Line $Line -Kind 'registry' -Name $null)) }
            }
            return
        }
        if (($Table -ceq 'packages') -or ($Table -ceq 'dev-packages')) {
            Add-PcgRepoTomlDep -Deps $Deps -Sources $Sources -Name $Key -Value $Value -Line $Line
        }
    }
    Read-PcgRepoTomlDocument -Text $Text -OnTable $onTable -OnKey $onKey -OnArrayItem $null
}

function Read-PcgRepoPoetryLock {
    param([string]$Text, $Deps, $Sources)
    $ctx = @{ Cur = $null; InSource = $false }
    $all = [System.Collections.Generic.List[object]]::new()
    $onTable = {
        param($Header, $Line, $IsArray)
        if ($IsArray -and ($Header -ceq 'package')) {
            $ctx.Cur = @{ Name = $null; Line = $Line; Version = $null; Type = $null; Url = $null; UrlLine = 0 }
            $all.Add($ctx.Cur)
            $ctx.InSource = $false
        } elseif ($Header -ceq 'package.source') {
            $ctx.InSource = $true
        } else {
            $ctx.InSource = $false
            if (-not $Header.StartsWith('package.')) { $ctx.Cur = $null }
        }
    }
    $onKey = {
        param($Table, $Key, $Value, $Line)
        if ($null -eq $ctx.Cur) { return }
        $s = Get-PcgRepoTomlScalar $Value
        if ($ctx.InSource) {
            if ($Key -ceq 'type') { $ctx.Cur.Type = $s }
            elseif ($Key -ceq 'url') { $ctx.Cur.Url = $s; $ctx.Cur.UrlLine = $Line }
            return
        }
        if ($Table -cne 'package') { return }
        if ($Key -ceq 'name') { $ctx.Cur.Name = $s; $ctx.Cur.Line = $Line }
        elseif ($Key -ceq 'version') { $ctx.Cur.Version = $s }
    }
    Read-PcgRepoTomlDocument -Text $Text -OnTable $onTable -OnKey $onKey -OnArrayItem $null
    foreach ($p in $all) {
        if ([string]::IsNullOrEmpty($p.Name)) { continue }
        $res = $null
        $kind = $null
        if (-not [string]::IsNullOrEmpty($p.Url)) {
            switch ([string]$p.Type) {
                'git'       { $kind = 'git'; $res = $p.Url }
                'url'       { $kind = 'resolved'; $res = $p.Url }
                'legacy'    { $kind = 'resolved'; $res = $p.Url }
                'file'      { $kind = 'spec'; $res = 'file:' + $p.Url }
                default     { }
            }
        }
        $Deps.Add((New-PcgRepoDep -Name $p.Name -Version (Get-PcgRepoExactVersion $p.Version) -Line $p.Line -Resolved $res))
        if ($null -ne $kind) { $Sources.Add((New-PcgRepoSource -Url $res -Line $p.UrlLine -Kind $kind -Name $p.Name)) }
    }
}

function Read-PcgRepoPipfileLock {
    param($Root, $Deps, $Sources)
    if (-not (Test-PcgRepoJObject $Root)) { throw 'not an object' }
    $meta = Get-PcgRepoJValue -Node $Root -Name '_meta'
    $srcs = Get-PcgRepoJValue -Node $meta -Name 'sources'
    if (Test-PcgRepoJArray $srcs) {
        foreach ($s in $srcs.v) {
            $u = Get-PcgRepoJProp -Node $s -Name 'url'
            if (($null -ne $u) -and ($u.Value -is [string])) {
                $Sources.Add((New-PcgRepoSource -Url $u.Value -Line $u.Line -Kind 'registry' -Name $null))
            }
        }
    }
    foreach ($section in @('default', 'develop')) {
        $obj = Get-PcgRepoJValue -Node $Root -Name $section
        if (-not (Test-PcgRepoJObject $obj)) { continue }
        for ($i = 0; $i -lt $obj.k.Count; $i++) {
            $name = $obj.k[$i]
            $entry = $obj.v[$i]
            $line = $obj.l[$i]
            $ver = Get-PcgRepoExactVersion (Get-PcgRepoJString -Node $entry -Name 'version')
            $res = $null
            $git = Get-PcgRepoJString -Node $entry -Name 'git'
            $file = Get-PcgRepoJString -Node $entry -Name 'file'
            if ($null -ne $git) { $res = $git; if ($res -notmatch '^git\+') { $res = 'git+' + $res } }
            elseif ($null -ne $file) { $res = $file }
            $Deps.Add((New-PcgRepoDep -Name $name -Version $ver -Line $line -Resolved $res))
            if ($null -ne $res) { $Sources.Add((New-PcgRepoSource -Url $res -Line $line -Kind 'spec' -Name $name)) }
        }
    }
}

function Read-PcgRepoPipConf {
    param([string]$Text, $Sources)
    $lines = Split-PcgRepoLines $Text
    $inUrlKey = $false
    for ($i = 0; $i -lt $lines.Count; $i++) {
        $raw = $lines[$i]
        $t = $raw.Trim()
        if (($t.Length -eq 0) -or $t.StartsWith('#') -or $t.StartsWith(';')) { continue }
        $indented = ($raw.Length -gt 0) -and [char]::IsWhiteSpace($raw[0])
        if ($indented -and $inUrlKey) {
            foreach ($u in ($t -split '\s+')) {
                if ($u.Length -gt 0) { $Sources.Add((New-PcgRepoSource -Url $u -Line ($i + 1) -Kind 'registry' -Name $null)) }
            }
            continue
        }
        $inUrlKey = $false
        if ($t.StartsWith('[')) { continue }
        $m = [regex]::Match($t, '^(index[-_]url|extra[-_]index[-_]url)\s*[=:]\s*(.*)\z')
        if ($m.Success) {
            $inUrlKey = $true
            foreach ($u in ($m.Groups[2].Value.Trim() -split '\s+')) {
                if ($u.Length -gt 0) { $Sources.Add((New-PcgRepoSource -Url $u -Line ($i + 1) -Kind 'registry' -Name $null)) }
            }
        }
    }
}

function Read-PcgRepoDistInfo {
    param([string]$Text, $Deps)
    $lines = Split-PcgRepoLines $Text
    $name = $null; $line = 0; $ver = $null
    for ($i = 0; $i -lt $lines.Count; $i++) {
        $t = $lines[$i]
        if ($t.Length -eq 0) { break }
        $m = [regex]::Match($t, '^Name:\s*(.+?)\s*\z')
        if ($m.Success -and ($null -eq $name)) { $name = $m.Groups[1].Value; $line = $i + 1; continue }
        $m = [regex]::Match($t, '^Version:\s*(.+?)\s*\z')
        if ($m.Success -and ($null -eq $ver)) { $ver = $m.Groups[1].Value }
    }
    if ($null -ne $name) { $Deps.Add((New-PcgRepoDep -Name $name -Version $ver -Line $line -Resolved $null)) }
}

# ---------------------------------------------------------------- Composer

$PcgRepoComposerPlatform = @('php', 'php-64bit', 'php-ipv6', 'php-zts', 'php-debug', 'hhvm', 'composer', 'composer-plugin-api', 'composer-runtime-api')

function Test-PcgRepoComposerPlatform {
    param([string]$Name)
    $n = $Name.ToLowerInvariant()
    if ($PcgRepoComposerPlatform -ccontains $n) { return $true }
    if ($n.StartsWith('ext-') -or $n.StartsWith('lib-')) { return $true }
    return $false
}

function Read-PcgRepoComposerJson {
    param($Root, $Deps, $Sources)
    if (-not (Test-PcgRepoJObject $Root)) { throw 'not an object' }
    foreach ($section in @('require', 'require-dev')) {
        $obj = Get-PcgRepoJValue -Node $Root -Name $section
        if (-not (Test-PcgRepoJObject $obj)) { continue }
        for ($i = 0; $i -lt $obj.k.Count; $i++) {
            $name = $obj.k[$i]
            if ([string]::IsNullOrEmpty($name) -or (Test-PcgRepoComposerPlatform $name)) { continue }
            $val = $obj.v[$i]
            $ver = $null
            if ($val -is [string]) { $ver = Get-PcgRepoExactVersion $val }
            $Deps.Add((New-PcgRepoDep -Name $name -Version $ver -Line $obj.l[$i] -Resolved $null))
        }
    }
    $repos = Get-PcgRepoJProp -Node $Root -Name 'repositories'
    if ($null -eq $repos) { return }
    $list = @()
    if (Test-PcgRepoJArray $repos.Value) {
        for ($i = 0; $i -lt $repos.Value.v.Count; $i++) { $list += , @($repos.Value.v[$i], $repos.Value.l[$i]) }
    } elseif (Test-PcgRepoJObject $repos.Value) {
        for ($i = 0; $i -lt $repos.Value.v.Count; $i++) { $list += , @($repos.Value.v[$i], $repos.Value.l[$i]) }
    }
    foreach ($pair in $list) {
        $repo = $pair[0]
        if (-not (Test-PcgRepoJObject $repo)) { continue }
        $u = Get-PcgRepoJProp -Node $repo -Name 'url'
        if (($null -ne $u) -and ($u.Value -is [string])) {
            $Sources.Add((New-PcgRepoSource -Url $u.Value -Line $u.Line -Kind 'registry' -Name $null))
        } else {
            $type = Get-PcgRepoJString -Node $repo -Name 'type'
            if ($null -eq $type) { $type = '?' }
            $Sources.Add((New-PcgRepoSource -Url ('type:' + $type) -Line ([int]$pair[1]) -Kind 'registry' -Name $null))
        }
    }
}

function Read-PcgRepoComposerPackages {
    # Internal: packages array of composer.lock / installed.json.
    param($Array, $Deps, $Sources, [switch]$NamesOnly)
    if (-not (Test-PcgRepoJArray $Array)) { return }
    foreach ($pkg in $Array.v) {
        if (-not (Test-PcgRepoJObject $pkg)) { continue }
        $n = Get-PcgRepoJProp -Node $pkg -Name 'name'
        if (($null -eq $n) -or (-not ($n.Value -is [string]))) { continue }
        $ver = Get-PcgRepoJString -Node $pkg -Name 'version'
        if ($NamesOnly) {
            $Deps.Add((New-PcgRepoDep -Name $n.Value -Version $ver -Line $n.Line -Resolved $null))
            continue
        }
        $res = $null; $resLine = 0; $kind = $null
        $dist = Get-PcgRepoJValue -Node $pkg -Name 'dist'
        $du = Get-PcgRepoJProp -Node $dist -Name 'url'
        if (($null -ne $du) -and ($du.Value -is [string]) -and ($du.Value.Length -gt 0)) {
            $res = $du.Value; $resLine = $du.Line; $kind = 'resolved'
            if ((Get-PcgRepoJString -Node $dist -Name 'type') -ceq 'path') { $kind = 'spec'; $res = 'file:' + $res }
        } else {
            $src = Get-PcgRepoJValue -Node $pkg -Name 'source'
            $su = Get-PcgRepoJProp -Node $src -Name 'url'
            if (($null -ne $su) -and ($su.Value -is [string]) -and ($su.Value.Length -gt 0)) {
                $res = $su.Value; $resLine = $su.Line; $kind = 'resolved'
                if ((Get-PcgRepoJString -Node $src -Name 'type') -ceq 'git') { $kind = 'git' }
            }
        }
        $Deps.Add((New-PcgRepoDep -Name $n.Value -Version $ver -Line $n.Line -Resolved $res))
        if ($null -ne $kind) { $Sources.Add((New-PcgRepoSource -Url $res -Line $resLine -Kind $kind -Name $n.Value)) }
    }
}

# ---------------------------------------------------------------- entry

function Read-PcgRepoManifest {
    # Parses one manifest. Returns $null when the text cannot be parsed.
    param(
        [AllowNull()][AllowEmptyString()][string]$RelPath,
        [string]$Kind,
        [AllowNull()][AllowEmptyString()][string]$Text
    )
    $eco = $null
    $info = Get-PcgRepoManifestKind -RelPath $RelPath
    if ($null -ne $info) { $eco = $info.Ecosystem }
    if ($null -eq $eco) {
        switch -CaseSensitive ($Kind) {
            { @('package.json', 'package-lock.json', 'yarn.lock', 'pnpm-lock.yaml', 'npmrc') -ccontains $_ } { $eco = 'npm' }
            { @('requirements', 'pyproject', 'setup.py', 'setup.cfg', 'Pipfile', 'Pipfile.lock', 'poetry.lock', 'pipconf') -ccontains $_ } { $eco = 'pypi' }
            { @('composer.json', 'composer.lock') -ccontains $_ } { $eco = 'composer' }
        }
    }
    if ($null -eq $eco) { return $null }
    if ($null -eq $Text) { $Text = '' }
    $truncated = $false
    if ($Text.Length -gt $PcgRepoManifestMaxChars) {
        $Text = $Text.Substring(0, $PcgRepoManifestMaxChars)
        $truncated = $true
    }
    if (($Text.Length -gt 0) -and ([int]$Text[0] -eq 0xFEFF)) { $Text = $Text.Substring(1) }
    $deps = [System.Collections.Generic.List[object]]::new()
    $sources = [System.Collections.Generic.List[object]]::new()
    try {
        switch -CaseSensitive ($Kind) {
            'package.json'      { Read-PcgRepoPackageJson -Root (ConvertFrom-PcgRepoJson -Text $Text -Lenient:$truncated) -Deps $deps -Sources $sources }
            'package-lock.json' { Read-PcgRepoPackageLock -Root (ConvertFrom-PcgRepoJson -Text $Text -Lenient:$truncated) -Deps $deps -Sources $sources }
            'yarn.lock'         { Read-PcgRepoYarnLock -Text $Text -Deps $deps -Sources $sources }
            'pnpm-lock.yaml'    { Read-PcgRepoPnpmLock -Text $Text -Deps $deps -Sources $sources }
            'npmrc'             { Read-PcgRepoNpmrc -Text $Text -Sources $sources }
            'requirements'      { Read-PcgRepoRequirements -Text $Text -Deps $deps -Sources $sources }
            'pyproject'         { Read-PcgRepoPyproject -Text $Text -Deps $deps -Sources $sources }
            'setup.py'          { Read-PcgRepoSetupPy -Text $Text -Deps $deps -Sources $sources }
            'setup.cfg'         { Read-PcgRepoSetupCfg -Text $Text -Deps $deps -Sources $sources }
            'Pipfile'           { Read-PcgRepoPipfile -Text $Text -Deps $deps -Sources $sources }
            'Pipfile.lock'      { Read-PcgRepoPipfileLock -Root (ConvertFrom-PcgRepoJson -Text $Text -Lenient:$truncated) -Deps $deps -Sources $sources }
            'poetry.lock'       { Read-PcgRepoPoetryLock -Text $Text -Deps $deps -Sources $sources }
            'pipconf'           { Read-PcgRepoPipConf -Text $Text -Sources $sources }
            'composer.json'     { Read-PcgRepoComposerJson -Root (ConvertFrom-PcgRepoJson -Text $Text -Lenient:$truncated) -Deps $deps -Sources $sources }
            'composer.lock'     {
                $root = ConvertFrom-PcgRepoJson -Text $Text -Lenient:$truncated
                if (-not (Test-PcgRepoJObject $root)) { throw 'not an object' }
                Read-PcgRepoComposerPackages -Array (Get-PcgRepoJValue -Node $root -Name 'packages') -Deps $deps -Sources $sources
                Read-PcgRepoComposerPackages -Array (Get-PcgRepoJValue -Node $root -Name 'packages-dev') -Deps $deps -Sources $sources
            }
            'installed-name'    {
                if ($eco -ceq 'pypi') {
                    Read-PcgRepoDistInfo -Text $Text -Deps $deps
                } elseif ($eco -ceq 'npm') {
                    $root = ConvertFrom-PcgRepoJson -Text $Text -Lenient:$truncated
                    $n = Get-PcgRepoJProp -Node $root -Name 'name'
                    if (($null -ne $n) -and ($n.Value -is [string])) {
                        $deps.Add((New-PcgRepoDep -Name $n.Value -Version (Get-PcgRepoJString -Node $root -Name 'version') -Line $n.Line -Resolved $null))
                    }
                } else {
                    $root = ConvertFrom-PcgRepoJson -Text $Text -Lenient:$truncated
                    $arr = $root
                    if (Test-PcgRepoJObject $root) { $arr = Get-PcgRepoJValue -Node $root -Name 'packages' }
                    Read-PcgRepoComposerPackages -Array $arr -Deps $deps -Sources $sources -NamesOnly
                }
            }
            default { return $null }
        }
    } catch {
        if (-not $truncated) { return $null }
    }
    # Lists, not '$a += $x' (quadratic copying on lockfiles with thousands of entries).
    $depList = [System.Collections.Generic.List[object]]::new()
    foreach ($d in $deps) { if ($d.Name.Length -gt 0) { $depList.Add($d) } }
    $srcList = [System.Collections.Generic.List[object]]::new()
    foreach ($s in $sources) { if ($s.Url.Length -gt 0) { $srcList.Add($s) } }
    return @{ Ecosystem = $eco; Deps = $depList.ToArray(); Sources = $srcList.ToArray(); Truncated = $truncated }
}
