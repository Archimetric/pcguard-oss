# json.ps1 - JSON in, JSON out, and the loaders for rules, lists and messages
# (Windows PowerShell 5.1).
#
# Reading is strict UTF-8 (a BOM is tolerated, invalid bytes are an error).
# Writing never uses ConvertTo-Json: in 5.1 it unrolls one-element arrays and
# escapes some characters in surprising ways.
# This file must stay pure ASCII; non-ASCII code points are written as [char] values.

function Get-PcgField {
    # Reads one field from a hashtable, ordered dictionary or object without
    # throwing under Set-StrictMode when the field does not exist.
    param($Object, [string]$Name)
    if ($null -eq $Object) { return $null }
    if ($Object -is [System.Collections.IDictionary]) {
        # Enumerating keys avoids IDictionary.Contains, which Constrained
        # Language Mode refuses on an ordered dictionary.
        if (@($Object.Keys) -ccontains $Name) { return $Object[$Name] }
        return $null
    }
    $prop = $Object.PSObject.Properties[$Name]
    if ($null -eq $prop) { return $null }
    return $prop.Value
}

function Read-PcgTextStrict {
    # Internal: file -> string with strict UTF-8 decoding (BOM stripped).
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw ('file not found: ' + (Split-Path -Leaf $Path))
    }
    $leaf = Split-Path -Leaf $Path
    if (Test-PcgFullLanguage) {
        $bytes = [System.IO.File]::ReadAllBytes($Path)
        $start = 0
        if (($bytes.Length -ge 3) -and ($bytes[0] -eq 0xEF) -and ($bytes[1] -eq 0xBB) -and ($bytes[2] -eq 0xBF)) { $start = 3 }
        $strict = New-Object System.Text.UTF8Encoding($false, $true)
        try {
            return $strict.GetString($bytes, $start, $bytes.Length - $start)
        } catch {
            throw ('invalid UTF-8 in file: ' + $leaf)
        }
    }
    # Constrained Language Mode: byte APIs are blocked. Decode with the cmdlet
    # and treat the replacement character as the invalid-bytes signal.
    $text = Get-Content -LiteralPath $Path -Raw -Encoding UTF8
    if ($null -eq $text) { return '' }
    if ($text.IndexOf([char]0xFFFD) -ge 0) {
        throw ('invalid UTF-8 in file: ' + $leaf)
    }
    return $text
}

function Read-PcgJsonFile {
    # Parses a JSON file into objects. Throws on a missing file, invalid UTF-8,
    # empty content or invalid JSON.
    param([Parameter(Mandatory = $true)][string]$Path)
    $text = Read-PcgTextStrict -Path $Path
    if ([string]::IsNullOrWhiteSpace($text)) {
        throw ('empty JSON file: ' + (Split-Path -Leaf $Path))
    }
    try {
        return (ConvertFrom-Json -InputObject $text)
    } catch {
        throw ('invalid JSON in file: ' + (Split-Path -Leaf $Path))
    }
}

function Get-PcgRuleFileName {
    # Internal: accepts a bare file name only, so a caller cannot walk out of rules\.
    param([string]$FileName)
    if ([string]::IsNullOrEmpty($FileName) -or ($FileName -notmatch '^[A-Za-z0-9][A-Za-z0-9._\-]*\z') -or ($FileName -match '\.\.')) {
        throw 'invalid data file name'
    }
    return $FileName
}

function Get-PcgRules {
    # rule_id -> rule object, from <root>\rules\<FileName>.
    param([string]$FileName = 'link-rules.json')
    $name = Get-PcgRuleFileName -FileName $FileName
    $path = Join-Path (Join-Path (Get-PcgRoot) 'rules') $name
    $obj = Read-PcgJsonFile -Path $path
    $table = @{}
    $rules = Get-PcgField -Object $obj -Name 'rules'
    foreach ($rule in @($rules)) {
        if ($null -eq $rule) { continue }
        $id = Get-PcgField -Object $rule -Name 'rule_id'
        if ($id -is [string]) { $table[$id] = $rule }
    }
    return $table
}

function Get-PcgList {
    # The items array of <root>\rules\lists\<FileName>. Always an array.
    param([string]$FileName = 'brands.json')
    $name = Get-PcgRuleFileName -FileName $FileName
    $path = Join-Path (Join-Path (Join-Path (Get-PcgRoot) 'rules') 'lists') $name
    $obj = Read-PcgJsonFile -Path $path
    $items = Get-PcgField -Object $obj -Name 'items'
    if ($null -eq $items) { return , @() }
    return , @($items)
}

function Get-PcgMessages {
    # Parsed messages-<lang>.json of engine\common: { schema_version, messages:
    # { key: text } }. Lang defaults to the configured language (Get-PcgLang).
    param([string]$Lang = '')
    if ([string]::IsNullOrEmpty($Lang)) { $Lang = Get-PcgLang }
    if (@('ko', 'en') -cnotcontains $Lang) { $Lang = 'ko' }
    $path = Join-Path (Join-Path (Join-Path (Get-PcgRoot) 'engine') 'common') ('messages-' + $Lang + '.json')
    return (Read-PcgJsonFile -Path $path)
}

function Get-PcgMessage {
    # One message by key in the configured language. Never throws: returns the
    # key itself when the file or the key is missing (there is no fallback to
    # the other language, L10N-01), so callers always have something to print.
    param([Parameter(Mandatory = $true)][string]$Key, [string]$Lang = '')
    try {
        $all = Get-PcgMessages -Lang $Lang
        $table = Get-PcgField -Object $all -Name 'messages'
        $text = Get-PcgField -Object $table -Name $Key
        if (($text -is [string]) -and ($text.Length -gt 0)) { return $text }
    } catch { }
    return $Key
}

function ConvertTo-PcgJsonString {
    # Internal: a JSON string literal. Escapes quote, backslash, characters
    # below 0x20, U+2028, U+2029 and unpaired surrogates; other characters
    # (Korean and so on) are kept as-is.
    param([AllowNull()][string]$Text)
    if ($null -eq $Text) { return 'null' }
    $special = '[\\"\x00-\x1f' + [char]0x2028 + [char]0x2029 + [char]0xD800 + '-' + [char]0xDFFF + ']'
    if (-not [regex]::IsMatch($Text, $special)) { return ('"' + $Text + '"') }

    $parts = @()
    $pos = 0
    $skipUntil = -1
    foreach ($m in [regex]::Matches($Text, $special)) {
        if ($m.Index -lt $skipUntil) { continue }
        $code = [int]$m.Value[0]
        $escape = $null
        if ($code -eq 34) { $escape = '\"' }
        elseif ($code -eq 92) { $escape = '\\' }
        elseif ($code -eq 8) { $escape = '\b' }
        elseif ($code -eq 9) { $escape = '\t' }
        elseif ($code -eq 10) { $escape = '\n' }
        elseif ($code -eq 12) { $escape = '\f' }
        elseif ($code -eq 13) { $escape = '\r' }
        elseif (($code -ge 0xD800) -and ($code -le 0xDBFF)) {
            # A valid surrogate pair is an ordinary astral character: keep both halves.
            $next = $m.Index + 1
            if (($next -lt $Text.Length) -and ([int]$Text[$next] -ge 0xDC00) -and ([int]$Text[$next] -le 0xDFFF)) {
                $skipUntil = $next + 1
                continue
            }
            $escape = '\u' + ('{0:x4}' -f $code)
        }
        else { $escape = '\u' + ('{0:x4}' -f $code) }
        $parts += $Text.Substring($pos, $m.Index - $pos)
        $parts += $escape
        $pos = $m.Index + 1
    }
    $parts += $Text.Substring($pos)
    return ('"' + (-join $parts) + '"')
}

function ConvertTo-PcgJsonValue {
    # Internal recursive worker of ConvertTo-PcgJson. Always returns one string.
    param($Value, [int]$Level)
    if ($null -eq $Value) { return 'null' }
    if ($Value -is [System.DBNull]) { return 'null' }
    if ($Level -gt 32) { return 'null' }

    if ($Value -is [string]) { return (ConvertTo-PcgJsonString -Text $Value) }
    if ($Value -is [char]) { return (ConvertTo-PcgJsonString -Text ([string]$Value)) }
    if ($Value -is [bool]) {
        if ($Value) { return 'true' } else { return 'false' }
    }
    if (($Value -is [int]) -or ($Value -is [long]) -or ($Value -is [int16]) -or ($Value -is [byte]) -or
        ($Value -is [sbyte]) -or ($Value -is [uint16]) -or ($Value -is [uint32]) -or ($Value -is [uint64])) {
        return [string]$Value    # a PowerShell string cast is culture-invariant
    }
    if (($Value -is [double]) -or ($Value -is [single])) {
        if ([double]::IsNaN([double]$Value) -or [double]::IsInfinity([double]$Value)) { return 'null' }
        return [string]$Value
    }
    if ($Value -is [decimal]) { return [string]$Value }
    if ($Value -is [datetime]) { return (ConvertTo-PcgJsonString -Text ($Value.ToUniversalTime().ToString("yyyy-MM-dd'T'HH':'mm':'ss'Z'"))) }
    if ($Value -is [enum]) { return (ConvertTo-PcgJsonString -Text ([string]$Value)) }

    if ($Value -is [System.Collections.IDictionary]) {
        $keys = @($Value.Keys)
        if (-not ($Value -is [System.Collections.Specialized.OrderedDictionary])) {
            # Plain hashtables have no stable order; sort so output is deterministic.
            $keys = @($keys | Sort-Object -Property { [string]$_ })
        }
        $members = @()
        foreach ($k in $keys) {
            $members += ((ConvertTo-PcgJsonString -Text ([string]$k)) + ':' + (ConvertTo-PcgJsonValue -Value $Value[$k] -Level ($Level + 1)))
        }
        return ('{' + ($members -join ',') + '}')
    }

    if ($Value -is [System.Management.Automation.PSCustomObject]) {
        $members = @()
        foreach ($p in $Value.PSObject.Properties) {
            $v = $null
            try { $v = $p.Value } catch { $v = $null }
            $members += ((ConvertTo-PcgJsonString -Text ([string]$p.Name)) + ':' + (ConvertTo-PcgJsonValue -Value $v -Level ($Level + 1)))
        }
        return ('{' + ($members -join ',') + '}')
    }

    if ($Value -is [System.Collections.IEnumerable]) {
        $items = @()
        foreach ($item in $Value) {
            $items += (ConvertTo-PcgJsonValue -Value $item -Level ($Level + 1))
        }
        return ('[' + ($items -join ',') + ']')
    }

    # Anything else (paths, versions, ...): its text form.
    return (ConvertTo-PcgJsonString -Text ([string]$Value))
}

function ConvertTo-PcgJson {
    # Compact JSON text. [ordered] key order is preserved, empty arrays stay [],
    # one-element arrays stay arrays, $null is null. Nesting deeper than 32
    # levels is written as null instead of failing.
    param([AllowNull()]$InputObject)
    return (ConvertTo-PcgJsonValue -Value $InputObject -Level 0)
}
