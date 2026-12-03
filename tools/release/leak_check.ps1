# pcguard-oss release leak checker (Windows PowerShell 5.1)
#
# Usage:
#   leak_check.ps1 -ValuesFile <path> [-RepoPath <path>]        full mode
#   leak_check.ps1 -PatternsOnly [-Staged] [-RepoPath <path>]   type patterns only
#   leak_check.ps1 -PatternsOnly -Folder <path>                 type patterns on a plain folder
#                  (no git needed: worktree layer only, files and names, the top-level .git entry is
#                  skipped; used by tools\export-oss.ps1 on the result folder)
#
# stdout : exactly one JSON object (ASCII only, non-ASCII is \u-escaped).
# stderr : short human summary.
# exit   : 0 = pass, 1 = fail, 2 = usage_error.
#
# Rules this script keeps:
#   - A value from the values file is never printed. Hits name the values
#     file line number only. Path, ref and entry name components that match
#     a value or a type pattern are shown as <redacted>.
#   - The scanned repository is only read (git plumbing, optional locks off).
#   - Scanned content is only decoded and matched, never executed.
#   - The canary and clean controls are built under
#     %TEMP%\pcguard-leak-<runid>\ and left there (nothing is deleted).
param(
    [string]$ValuesFile,
    [string]$RepoPath,
    [switch]$PatternsOnly,
    [switch]$Staged,
    [string]$Folder
)
$env:PSModulePath = [Environment]::GetEnvironmentVariable('PSModulePath', 'Machine')
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 1.0
$script:ExtraArgs = @($args)

Add-Type -AssemblyName System.IO.Compression

# ---------------------------------------------------------------- constants

$script:AllLayers = @('worktree', 'containers', 'history_blobs', 'commit_meta', 'refs', 'paths')
$script:EmailAllow = @('student.test@example.com', 'maintainer@pcguard-oss.invalid', 'noreply@anthropic.com', '253606876+junsu0505-art@users.noreply.github.com')
$script:Grades = @('BLOCK', 'REVIEW', 'CANARY')
$script:Categories = @('email', 'name', 'handle', 'ip', 'host', 'path', 'org', 'term', 'domain', 'canary')
$script:KeyNames = @('anthropic_key', 'openai_key', 'github_token', 'github_pat', 'aws_access_key',
    'google_api_key', 'slack_token', 'private_key_block', 'jwt')
$script:CanaryIds = @('wt-file', 'wt-name', 'wt-utf16', 'wt-cp949', 'wt-zip', 'wt-escaped',
    'hist-deleted', 'meta-author', 'meta-committer', 'meta-message', 'meta-tag', 'ref-branch',
    'case', 'enc-base64', 'enc-html', 'enc-percent', 'enc-fullwidth', 'enc-nfd', 'wt-gzip')
$script:MaxEntryBytes = 64MB
$script:B64MinNeedle = 6
$script:B64MinValueBytes = 5
$script:NoHooksDir = ''

$script:Utf8 = New-Object System.Text.UTF8Encoding($false)
$script:Utf16 = [System.Text.Encoding]::Unicode
$script:Cp949 = [System.Text.Encoding]::GetEncoding(949)
$script:FormC = [System.Text.NormalizationForm]::FormC
$script:FormD = [System.Text.NormalizationForm]::FormD
$script:RxOpt = [System.Text.RegularExpressions.RegexOptions]::CultureInvariant
$script:RxOptCi = $script:RxOpt -bor [System.Text.RegularExpressions.RegexOptions]::IgnoreCase
$script:RxOptCompiled = $script:RxOpt -bor [System.Text.RegularExpressions.RegexOptions]::Compiled

$script:NonAsciiRe = New-Object regex('[^\x00-\x7F]', $script:RxOpt)
$script:FwFindRe = New-Object regex(('[' + [char]0xFF01 + '-' + [char]0xFF5E + [char]0x3000 + ']'), $script:RxOpt)
$script:HangulRe = New-Object regex(('[' + [char]0xAC00 + '-' + [char]0xD7A3 + ']'), $script:RxOpt)
$script:LoneSurrogateRe = New-Object regex('[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]', $script:RxOpt)
$script:JsonEscRe = New-Object regex('\\[uU]([0-9A-Fa-f]{4})', $script:RxOpt)
$script:HtmlEntRe = New-Object regex('&#[xX]([0-9A-Fa-f]{1,6});?|&#([0-9]{1,7});?|&([A-Za-z]{2,8});', $script:RxOpt)
$script:PercentRe = New-Object regex('(?:%[0-9A-Fa-f]{2})+', $script:RxOpt)

# Type patterns. Names are what pattern_hits report; the matched text never is.
$script:EmailRe = New-Object regex(
    '(?<![A-Za-z0-9._%+\-])[A-Za-z0-9._%+\-]+@[A-Za-z0-9](?:[A-Za-z0-9\-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9\-]*[A-Za-z0-9])?)*\.[A-Za-z]{2,24}(?![A-Za-z0-9\-])',
    $script:RxOptCompiled)
$script:Ipv4Re = New-Object regex(
    '(?<![0-9.])(25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])\.(25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])\.(25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])\.(25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])(?![0-9]|\.[0-9])',
    $script:RxOptCompiled)
$script:UsersRe = New-Object regex(
    '(?<![A-Za-z0-9])(?:[A-Za-z]:(?:\\{1,2}|/)|/[A-Za-z]/)Users(?:\\{1,2}|/)(?<name>[^\\/\s"''<>|:*?\x00]+)',
    ($script:RxOptCompiled -bor [System.Text.RegularExpressions.RegexOptions]::IgnoreCase))
$script:DriveRe = New-Object regex(
    '(?<![A-Za-z0-9])[A-Za-z]:(?:\\{1,2}|/)(?=[^\s\\/"''<>|*?])',
    $script:RxOptCompiled)

$script:HtmlNamed = New-Object 'System.Collections.Generic.Dictionary[string,string]'
foreach ($pair in @(
        @('amp', '&'), @('lt', '<'), @('gt', '>'), @('quot', '"'), @('apos', "'"),
        @('commat', '@'), @('period', '.'), @('hyphen', '-'), @('dash', '-'), @('lowbar', '_'),
        @('colon', ':'), @('sol', '/'), @('bsol', '\'), @('num', '#'), @('excl', '!'),
        @('plus', '+'), @('equals', '='), @('percnt', '%'), @('comma', ','), @('semi', ';'),
        @('nbsp', ' '), @('dollar', '$'), @('quest', '?'), @('ast', '*'), @('Tab', ' '))) {
    $script:HtmlNamed[$pair[0]] = $pair[1]
}

$script:FwEval = [System.Text.RegularExpressions.MatchEvaluator] {
    param($m)
    $c = [int]$m.Value[0]
    if ($c -eq 0x3000) { return ' ' }
    return [string][char]($c - 0xFEE0)
}
$script:JsonEval = [System.Text.RegularExpressions.MatchEvaluator] {
    param($m)
    return [string][char][Convert]::ToInt32($m.Groups[1].Value, 16)
}
$script:HtmlEval = [System.Text.RegularExpressions.MatchEvaluator] {
    param($m)
    $cp = -1
    if ($m.Groups[1].Success) { $cp = [Convert]::ToInt32($m.Groups[1].Value, 16) }
    elseif ($m.Groups[2].Success) { $cp = [int]$m.Groups[2].Value }
    else {
        $name = $m.Groups[3].Value
        if ($script:HtmlNamed.ContainsKey($name)) { return $script:HtmlNamed[$name] }
        return $m.Value
    }
    if ($cp -lt 0 -or $cp -gt 0x10FFFF -or ($cp -ge 0xD800 -and $cp -le 0xDFFF)) { return $m.Value }
    return [char]::ConvertFromUtf32($cp)
}
$script:PercentEval = [System.Text.RegularExpressions.MatchEvaluator] {
    param($m)
    $hex = $m.Value.Replace('%', '')
    $bytes = New-Object byte[] ($hex.Length / 2)
    for ($i = 0; $i -lt $bytes.Length; $i++) { $bytes[$i] = [Convert]::ToByte($hex.Substring($i * 2, 2), 16) }
    return $script:Utf8.GetString($bytes)
}

# ---------------------------------------------------------------- output

function ConvertTo-JsonString([string]$s) {
    $sb = New-Object System.Text.StringBuilder ($s.Length + 2)
    [void]$sb.Append('"')
    foreach ($ch in $s.ToCharArray()) {
        $c = [int]$ch
        if ($c -eq 0x22) { [void]$sb.Append('\"') }
        elseif ($c -eq 0x5C) { [void]$sb.Append('\\') }
        elseif ($c -lt 0x20 -or $c -gt 0x7E) { [void]$sb.Append(('\u{0:x4}' -f $c)) }
        else { [void]$sb.Append($ch) }
    }
    [void]$sb.Append('"')
    return $sb.ToString()
}

function ConvertTo-JsonText($o) {
    if ($null -eq $o) { return 'null' }
    if ($o -is [bool]) { if ($o) { return 'true' } else { return 'false' } }
    if ($o -is [int] -or $o -is [long]) { return [string]$o }
    if ($o -is [string]) { return (ConvertTo-JsonString $o) }
    if ($o -is [System.Collections.IDictionary]) {
        $parts = foreach ($k in @($o.Keys)) { (ConvertTo-JsonString ([string]$k)) + ':' + (ConvertTo-JsonText $o[$k]) }
        return '{' + (@($parts) -join ',') + '}'
    }
    if ($o -is [System.Collections.IEnumerable]) {
        $parts = foreach ($e in $o) { ConvertTo-JsonText $e }
        return '[' + (@($parts) -join ',') + ']'
    }
    return (ConvertTo-JsonString ([string]$o))
}

function ConvertTo-AsciiSafe([string]$s) {
    $sb = New-Object System.Text.StringBuilder
    foreach ($ch in $s.ToCharArray()) {
        $c = [int]$ch
        if ($c -lt 0x20 -or $c -gt 0x7E) { [void]$sb.Append(('\u{0:x4}' -f $c)) } else { [void]$sb.Append($ch) }
    }
    return $sb.ToString()
}

function Write-Err([string]$msg) {
    [Console]::Error.WriteLine((ConvertTo-AsciiSafe $msg))
}

function New-Result {
    $r = [ordered]@{}
    $r['scanned_layers'] = New-Object System.Collections.Generic.List[string]
    $r['target_head'] = ''
    $r['commits_scanned'] = 0
    $r['blobs_scanned'] = 0
    $r['hits'] = New-Object System.Collections.Generic.List[object]
    $r['pattern_hits'] = New-Object System.Collections.Generic.List[object]
    $r['canary'] = [ordered]@{ results = [ordered]@{}; clean_false_hits = 0 }
    $r['review_items'] = 0
    $r['precheck_failures'] = New-Object System.Collections.Generic.List[string]
    $r['result'] = 'fail'
    return $r
}

function Write-Result($res, [int]$code) {
    [Console]::Out.Write((ConvertTo-JsonText $res) + "`n")
    [Console]::Out.Flush()
    exit $code
}

function Exit-Usage([string]$why) {
    $r = New-Result
    $r['result'] = 'usage_error'
    Write-Err ('leak_check: usage_error: ' + $why)
    Write-Result $r 2
}

# ---------------------------------------------------------------- processes

function Format-ProcArg([string]$a) {
    if ($a.Length -gt 0 -and $a -notmatch '[\s"]') { return $a }
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append('"')
    $bs = 0
    foreach ($ch in $a.ToCharArray()) {
        if ($ch -eq [char]92) { $bs++; continue }
        if ($ch -eq [char]34) {
            [void]$sb.Append([char]92, (2 * $bs + 1)); [void]$sb.Append([char]34); $bs = 0; continue
        }
        if ($bs -gt 0) { [void]$sb.Append([char]92, $bs); $bs = 0 }
        [void]$sb.Append($ch)
    }
    if ($bs -gt 0) { [void]$sb.Append([char]92, (2 * $bs)) }
    [void]$sb.Append('"')
    return $sb.ToString()
}

function New-ProcInfo([string]$exe, [string[]]$argv, [string]$cwd, [hashtable]$envAdd) {
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $exe
    $psi.Arguments = (@($argv | ForEach-Object { Format-ProcArg $_ }) -join ' ')
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.RedirectStandardInput = $true
    $psi.CreateNoWindow = $true
    if ($cwd) { $psi.WorkingDirectory = $cwd }
    $psi.EnvironmentVariables['GIT_TERMINAL_PROMPT'] = '0'
    $psi.EnvironmentVariables['GIT_OPTIONAL_LOCKS'] = '0'
    if ($envAdd) { foreach ($k in $envAdd.Keys) { $psi.EnvironmentVariables[[string]$k] = [string]$envAdd[$k] } }
    return $psi
}

function Invoke-Native([string]$exe, [string[]]$argv, [string]$cwd, [hashtable]$envAdd) {
    $psi = New-ProcInfo $exe $argv $cwd $envAdd
    $p = [System.Diagnostics.Process]::Start($psi)
    $errTask = $p.StandardError.ReadToEndAsync()
    $p.StandardInput.Close()
    $ms = New-Object System.IO.MemoryStream
    $p.StandardOutput.BaseStream.CopyTo($ms)
    $p.WaitForExit()
    $null = $errTask.Result
    return @{ Code = $p.ExitCode; Out = $ms.ToArray() }
}

function Invoke-Git([string]$repo, [string[]]$gitArgs, [hashtable]$envAdd) {
    $all = @('-C', $repo, '-c', 'core.quotepath=off', '-c', 'color.ui=false', '-c', 'core.fsmonitor=false') + $gitArgs
    return (Invoke-Native 'git' $all $null $envAdd)
}

function Get-GitText([string]$repo, [string[]]$gitArgs) {
    $r = Invoke-Git $repo $gitArgs
    if ($r.Code -ne 0) { return $null }
    return $script:Utf8.GetString($r.Out)
}

function Open-CatFile([string]$repo) {
    $all = @('-C', $repo, '-c', 'core.fsmonitor=false', 'cat-file', '--batch')
    $psi = New-ProcInfo 'git' $all $null $null
    $p = [System.Diagnostics.Process]::Start($psi)
    $errTask = $p.StandardError.ReadToEndAsync()
    return @{
        P   = $p
        In  = $p.StandardInput.BaseStream
        Out = (New-Object System.IO.BufferedStream($p.StandardOutput.BaseStream, 65536))
        Err = $errTask
    }
}

function Read-GitObject($r, [string]$sha) {
    $req = [System.Text.Encoding]::ASCII.GetBytes($sha + "`n")
    $r.In.Write($req, 0, $req.Length)
    $r.In.Flush()
    $hdr = New-Object System.Collections.Generic.List[byte]
    while ($true) {
        $c = $r.Out.ReadByte()
        if ($c -lt 0) { throw (New-Object System.IO.EndOfStreamException('cat-file stream ended')) }
        if ($c -eq 10) { break }
        $hdr.Add([byte]$c)
    }
    $h = [System.Text.Encoding]::ASCII.GetString($hdr.ToArray()).Split(' ')
    if ($h.Count -lt 3) { return $null }
    $size = [int]$h[2]
    $buf = New-Object byte[] $size
    $off = 0
    while ($off -lt $size) {
        $n = $r.Out.Read($buf, $off, $size - $off)
        if ($n -le 0) { throw (New-Object System.IO.EndOfStreamException('cat-file stream ended')) }
        $off += $n
    }
    [void]$r.Out.ReadByte()
    return @{ Type = $h[1]; Bytes = $buf }
}

function Close-CatFile($r) {
    try { $r.In.Close() } catch { }
    $r.P.WaitForExit()
    $null = $r.Err.Result
}

# ---------------------------------------------------------------- text helpers

function ConvertTo-Nfc([string]$s) {
    try {
        if (-not $s.IsNormalized($script:FormC)) { $s = $s.Normalize($script:FormC) }
        return $s
    } catch {
        $t = $script:LoneSurrogateRe.Replace($s, [string][char]0xFFFD)
        try { return $t.Normalize($script:FormC) } catch { return $t }
    }
}

function ConvertTo-HalfWidth([string]$s) {
    if (-not $script:FwFindRe.IsMatch($s)) { return $s }
    return $script:FwFindRe.Replace($s, $script:FwEval)
}

function Get-Norm([string]$s) {
    return (ConvertTo-HalfWidth (ConvertTo-Nfc $s)).ToLowerInvariant()
}

function Get-PatternView([string]$s) {
    return (ConvertTo-HalfWidth (ConvertTo-Nfc $s))
}

function Get-DecodedViews([string]$text) {
    # Returns a list of @(form, decodedText) for JSON \u escapes, HTML entities
    # and percent encoding, only when decoding changes the text.
    $out = New-Object System.Collections.Generic.List[object]
    if ($script:JsonEscRe.IsMatch($text)) {
        $d = $script:JsonEscRe.Replace($text, $script:JsonEval)
        if (-not $d.Equals($text)) { $out.Add(@('json_escape', $d)) }
    }
    if ($text.IndexOf('&') -ge 0 -and $script:HtmlEntRe.IsMatch($text)) {
        $d = $script:HtmlEntRe.Replace($text, $script:HtmlEval)
        if (-not $d.Equals($text)) { $out.Add(@('html_entity', $d)) }
    }
    if ($text.IndexOf('%') -ge 0 -and $script:PercentRe.IsMatch($text)) {
        $d = $script:PercentRe.Replace($text, $script:PercentEval)
        if (-not $d.Equals($text)) { $out.Add(@('percent', $d)) }
    }
    return , $out
}

function Get-TextViews([byte[]]$b) {
    # Byte variants: UTF-8 always; UTF-16LE when the bytes hold NUL, a UTF-16LE
    # BOM, or are not valid UTF-8; cp949 when non-ASCII and not valid UTF-8.
    $views = New-Object System.Collections.Generic.List[object]
    $off = 0
    if ($b.Length -ge 3 -and $b[0] -eq 0xEF -and $b[1] -eq 0xBB -and $b[2] -eq 0xBF) { $off = 3 }
    $u8 = $script:Utf8.GetString($b, $off, $b.Length - $off)
    $views.Add(@{ Enc = 'utf8'; Text = $u8 })
    $isAscii = -not $script:NonAsciiRe.IsMatch($u8)
    $u8bad = $u8.IndexOf([char]0xFFFD) -ge 0
    $hasNul = [Array]::IndexOf($b, [byte]0) -ge 0
    $bom16 = ($b.Length -ge 2 -and $b[0] -eq 0xFF -and $b[1] -eq 0xFE)
    if ($hasNul -or $bom16 -or ((-not $isAscii) -and $u8bad)) {
        $o = 0
        if ($bom16) { $o = 2 }
        $len = ($b.Length - $o) - (($b.Length - $o) % 2)
        $views.Add(@{ Enc = 'utf16le'; Text = $script:Utf16.GetString($b, $o, $len) })
    }
    if ((-not $isAscii) -and $u8bad) {
        $views.Add(@{ Enc = 'cp949'; Text = $script:Cp949.GetString($b) })
    }
    return , $views
}

function Get-LineNo([string]$s, [int]$idx) {
    if ($idx -le 0) { return 1 }
    $n = 1
    $p = $s.IndexOf("`n")
    while ($p -ge 0 -and $p -lt $idx) { $n++; $p = $s.IndexOf("`n", $p + 1) }
    return $n
}

function Test-IsAlnum([char]$c) {
    $i = [int]$c
    return (($i -ge 0x30 -and $i -le 0x39) -or ($i -ge 0x41 -and $i -le 0x5A) -or ($i -ge 0x61 -and $i -le 0x7A))
}

# ---------------------------------------------------------------- value engine

$script:Values = New-Object System.Collections.Generic.List[object]
$script:ValuePrefilter = $null
$script:B64Re = $null
$script:B64Needles = New-Object System.Collections.Generic.List[object]
$script:SensCache = New-Object 'System.Collections.Generic.Dictionary[string,bool]'
$script:KeyPatterns = New-Object System.Collections.Generic.List[object]
$script:KeyPrefilter = $null

function New-ValueEntry([int]$line, [string]$grade, [string]$cat, [string]$raw, [string]$norm) {
    $isAscii = -not $script:NonAsciiRe.IsMatch($norm)
    if ($isAscii) {
        $parts = @(foreach ($ch in $norm.ToCharArray()) { [regex]::Escape([string]$ch) })
        $lb = ''; $la = ''
        if (Test-IsAlnum $norm[0]) { $lb = '(?<![A-Za-z0-9])' }
        if (Test-IsAlnum $norm[$norm.Length - 1]) { $la = '(?![A-Za-z0-9])' }
        $normSrc = $lb + ($parts -join '[-. ]?') + $la
        $plainSrc = $lb + ($parts -join '') + $la
        $rlb = ''; $rla = ''
        if (Test-IsAlnum $raw[0]) { $rlb = '(?<![A-Za-z0-9])' }
        if (Test-IsAlnum $raw[$raw.Length - 1]) { $rla = '(?![A-Za-z0-9])' }
        $rawSrc = $rlb + [regex]::Escape($raw) + $rla
    } else {
        $normSrc = [regex]::Escape($norm)
        $plainSrc = $normSrc
        $rawSrc = [regex]::Escape($raw)
    }
    return @{
        Line        = $line
        Grade       = $grade
        Category    = $cat
        Raw         = $raw
        Norm        = $norm
        IsAscii     = $isAscii
        Short       = ($norm.Length -lt 4)
        NormSrc     = $normSrc
        NormRe      = (New-Object regex($normSrc, $script:RxOpt))
        PlainNormRe = (New-Object regex($plainSrc, $script:RxOpt))
        RawRe       = (New-Object regex($rawSrc, $script:RxOpt))
        RawCiRe     = (New-Object regex($rawSrc, $script:RxOptCi))
    }
}

function Read-ValuesFile([string]$path) {
    $bytes = [System.IO.File]::ReadAllBytes($path)
    $text = $script:Utf8.GetString($bytes)
    if ($text.Length -gt 0 -and [int]$text[0] -eq 0xFEFF) { $text = $text.Substring(1) }
    $lines = $text -split "`r?`n"
    $vals = New-Object System.Collections.Generic.List[object]
    $bad = New-Object System.Collections.Generic.List[int]
    for ($i = 0; $i -lt $lines.Count; $i++) {
        $ln = $i + 1
        $l = $lines[$i]
        if ($l.Trim().Length -eq 0) { continue }
        if ($l.TrimStart().StartsWith('#')) { continue }
        $f = $l.Split("`t")
        if ($f.Count -ne 3) { $bad.Add($ln); continue }
        $g = $f[0].Trim().ToUpperInvariant()
        $c = $f[1].Trim().ToLowerInvariant()
        $raw = ConvertTo-Nfc ($f[2].Trim())
        if (($script:Grades -notcontains $g) -or ($script:Categories -notcontains $c) -or $raw.Length -eq 0) {
            $bad.Add($ln); continue
        }
        $norm = Get-Norm $raw
        if ($norm.Trim().Length -eq 0) { $bad.Add($ln); continue }
        $vals.Add((New-ValueEntry $ln $g $c $raw $norm))
    }
    return @{ Values = $vals; Bad = $bad }
}

function Get-B64Needles([byte[]]$vb) {
    $out = New-Object System.Collections.Generic.List[string]
    $skips = @(0, 2, 3)
    for ($k = 0; $k -lt 3; $k++) {
        $buf = New-Object byte[] ($k + $vb.Length)
        [Array]::Copy($vb, 0, $buf, $k, $vb.Length)
        $full = [int]([Math]::Floor($buf.Length / 3) * 3)
        if ($full -le 0) { continue }
        $s = [Convert]::ToBase64String($buf, 0, $full)
        if ($s.Length - $skips[$k] -lt $script:B64MinNeedle) { continue }
        $n = $s.Substring($skips[$k])
        $out.Add($n)
        $urlSafe = $n.Replace('+', '-').Replace('/', '_')
        if ($urlSafe -cne $n) { $out.Add($urlSafe) }
    }
    return , $out
}

function Initialize-ValueEngine($vals) {
    $script:Values = $vals
    if ($vals.Count -eq 0) { return }
    $srcs = @(foreach ($v in $vals) { '(?:' + $v.NormSrc + ')' })
    $script:ValuePrefilter = New-Object regex(($srcs -join '|'), $script:RxOptCompiled)
    $seen = New-Object 'System.Collections.Generic.HashSet[string]'
    foreach ($v in $vals) {
        $forms = New-Object System.Collections.Generic.List[string]
        $forms.Add($v.Raw)
        if ($v.Norm -cne $v.Raw) { $forms.Add($v.Norm) }
        foreach ($form in $forms) {
            $encs = @(@('utf8', $script:Utf8), @('utf16le', $script:Utf16))
            if (-not $v.IsAscii) { $encs += , @('cp949', $script:Cp949) }
            foreach ($e in $encs) {
                $vb = $e[1].GetBytes($form)
                if ($vb.Length -lt $script:B64MinValueBytes) { continue }
                foreach ($needle in (Get-B64Needles $vb)) {
                    $key = [string]$v.Line + '|' + $needle
                    if (-not $seen.Add($key)) { continue }
                    $script:B64Needles.Add(@{ Needle = $needle; Value = $v; Inner = $e[0] })
                }
            }
        }
    }
    if ($script:B64Needles.Count -gt 0) {
        $alts = @(foreach ($n in $script:B64Needles) { [regex]::Escape($n.Needle) })
        $script:B64Re = New-Object regex(($alts -join '|'), $script:RxOptCompiled)
    }
}

function Initialize-KeyPatterns([string]$path) {
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { return 'key-patterns.json not found' }
    try {
        $j = $script:Utf8.GetString([System.IO.File]::ReadAllBytes($path)) | ConvertFrom-Json
    } catch { return 'key-patterns.json is not valid JSON' }
    if ([string]$j.schema_version -ne '1') { return 'key-patterns.json schema_version is not 1' }
    $names = New-Object System.Collections.Generic.List[string]
    $srcs = New-Object System.Collections.Generic.List[string]
    foreach ($p in @($j.patterns)) {
        $n = [string]$p.name; $rx = [string]$p.regex
        if ($n.Length -eq 0 -or $rx.Length -eq 0) { return 'key-patterns.json has an entry without name or regex' }
        try {
            $re = New-Object regex($rx, $script:RxOpt, [TimeSpan]::FromSeconds(5))
        } catch { return ('key-patterns.json regex does not compile: ' + $n) }
        $script:KeyPatterns.Add(@{ Name = $n; Re = $re })
        $names.Add($n)
        $srcs.Add('(?:' + $rx + ')')
    }
    foreach ($k in $script:KeyNames) {
        if (-not $names.Contains($k)) { return ('key-patterns.json is missing pattern: ' + $k) }
    }
    $script:KeyPrefilter = New-Object regex(($srcs -join '|'), $script:RxOptCompiled, [TimeSpan]::FromSeconds(5))
    return $null
}

# ---------------------------------------------------------------- scan context

function New-ScanContext([bool]$doValues, [bool]$doPatterns, [bool]$doContainers, [string]$privateIpGrade) {
    return @{
        DoValues       = $doValues
        DoPatterns     = $doPatterns
        DoContainers   = $doContainers
        PrivateIpGrade = $privateIpGrade
        Hits           = (New-Object System.Collections.Generic.List[object])
        PatternHits    = (New-Object System.Collections.Generic.List[object])
        Keys           = (New-Object 'System.Collections.Generic.HashSet[string]')
        Commits        = 0
        Blobs          = 0
    }
}

function Add-ValueHit($ctx, [string]$layer, [string]$locBase, [int]$line, $v, [string]$variant) {
    $key = 'v|' + $layer + '|' + $locBase + '|' + $v.Line
    if (-not $ctx.Keys.Add($key)) { return }
    $loc = $locBase
    if ($line -gt 0) { $loc = $locBase + ':L' + $line }
    $h = [ordered]@{}
    $h['layer'] = $layer
    $h['location'] = $loc
    $h['values_line'] = [int]$v.Line
    $h['grade'] = $v.Grade
    $h['category'] = $v.Category
    $h['variant'] = $variant
    $ctx.Hits.Add($h)
}

function Add-PatternHit($ctx, [string]$layer, [string]$locBase, [int]$line, [string]$pattern, [string]$grade, [string]$variant) {
    $key = 'p|' + $layer + '|' + $locBase + '|' + $pattern + '|' + $line
    if (-not $ctx.Keys.Add($key)) { return }
    $loc = $locBase
    if ($line -gt 0) { $loc = $locBase + ':L' + $line }
    $h = [ordered]@{}
    $h['layer'] = $layer
    $h['location'] = $loc
    $h['pattern'] = $pattern
    $h['grade'] = $grade
    $h['variant'] = $variant
    $ctx.PatternHits.Add($h)
}

function Test-ValueKeySeen($ctx, [string]$layer, [string]$locBase, $v) {
    return $ctx.Keys.Contains('v|' + $layer + '|' + $locBase + '|' + $v.Line)
}

function Get-ValueForm($v, [string]$text) {
    if ($v.RawRe.IsMatch($text)) { return 'plain' }
    if ($v.RawCiRe.IsMatch($text)) { return 'case' }
    $hw = (ConvertTo-HalfWidth $text).ToLowerInvariant()
    if ($v.PlainNormRe.IsMatch($hw)) { return 'fullwidth' }
    if ($v.PlainNormRe.IsMatch((Get-Norm $text))) { return 'nfd' }
    return 'separator'
}

function Find-ValueHits($ctx, [string]$text, [string]$enc, [string]$layer, [string]$locBase, [bool]$withLine) {
    $norm = Get-Norm $text
    if ($script:ValuePrefilter.IsMatch($norm)) {
        foreach ($v in $script:Values) {
            if (Test-ValueKeySeen $ctx $layer $locBase $v) { continue }
            $m = $v.NormRe.Match($norm)
            if (-not $m.Success) { continue }
            $line = 0
            if ($withLine) { $line = Get-LineNo $norm $m.Index }
            Add-ValueHit $ctx $layer $locBase $line $v ($enc + '/' + (Get-ValueForm $v $text))
        }
    }
    foreach ($dv in (Get-DecodedViews $text)) {
        $dn = Get-Norm $dv[1]
        if (-not $script:ValuePrefilter.IsMatch($dn)) { continue }
        foreach ($v in $script:Values) {
            if (Test-ValueKeySeen $ctx $layer $locBase $v) { continue }
            $m = $v.NormRe.Match($dn)
            if (-not $m.Success) { continue }
            $line = 0
            if ($withLine) { $line = Get-LineNo $dn $m.Index }
            Add-ValueHit $ctx $layer $locBase $line $v ($enc + '/' + $dv[0])
        }
    }
    if ($null -ne $script:B64Re -and $script:B64Re.IsMatch($text)) {
        foreach ($n in $script:B64Needles) {
            $v = $n.Value
            if (Test-ValueKeySeen $ctx $layer $locBase $v) { continue }
            $idx = $text.IndexOf($n.Needle, [System.StringComparison]::Ordinal)
            if ($idx -lt 0) { continue }
            $line = 0
            if ($withLine) { $line = Get-LineNo $text $idx }
            Add-ValueHit $ctx $layer $locBase $line $v ($enc + '/base64-' + $n.Inner)
        }
    }
}

function Test-EmailAllowed([string]$s) {
    foreach ($a in $script:EmailAllow) {
        if ($s.Equals($a, [System.StringComparison]::OrdinalIgnoreCase)) { return $true }
    }
    return $false
}

function Get-IpClass([System.Text.RegularExpressions.Match]$m) {
    $o1 = [int]$m.Groups[1].Value
    $o2 = [int]$m.Groups[2].Value
    if ($o1 -eq 100 -and $o2 -ge 64 -and $o2 -le 127) { return 'cgnat_ip' }
    if ($o1 -eq 10) { return 'private_ip' }
    if ($o1 -eq 172 -and $o2 -ge 16 -and $o2 -le 31) { return 'private_ip' }
    if ($o1 -eq 192 -and $o2 -eq 168) { return 'private_ip' }
    return $null
}

function Find-PatternHits($ctx, [string]$text, [string]$enc, [string]$layer, [string]$locBase, [bool]$withLine) {
    $views = New-Object System.Collections.Generic.List[object]
    $views.Add(@('plain', $text))
    foreach ($dv in (Get-DecodedViews $text)) { $views.Add($dv) }
    foreach ($pv in $views) {
        $t = Get-PatternView $pv[1]
        $variant = $enc + '/' + $pv[0]
        foreach ($m in $script:EmailRe.Matches($t)) {
            if (Test-EmailAllowed $m.Value) { continue }
            $line = 0; if ($withLine) { $line = Get-LineNo $t $m.Index }
            Add-PatternHit $ctx $layer $locBase $line 'email' 'BLOCK' $variant
        }
        foreach ($m in $script:Ipv4Re.Matches($t)) {
            $cls = Get-IpClass $m
            if ($null -eq $cls) { continue }
            $grade = 'BLOCK'
            if ($cls -eq 'private_ip') { $grade = $ctx.PrivateIpGrade }
            $line = 0; if ($withLine) { $line = Get-LineNo $t $m.Index }
            Add-PatternHit $ctx $layer $locBase $line $cls $grade $variant
        }
        $userStarts = New-Object 'System.Collections.Generic.HashSet[int]'
        foreach ($m in $script:UsersRe.Matches($t)) {
            [void]$userStarts.Add($m.Index)
            if ($m.Groups['name'].Value.Equals('Public', [System.StringComparison]::OrdinalIgnoreCase)) { continue }
            $line = 0; if ($withLine) { $line = Get-LineNo $t $m.Index }
            Add-PatternHit $ctx $layer $locBase $line 'user_folder_path' 'BLOCK' $variant
        }
        foreach ($m in $script:DriveRe.Matches($t)) {
            if ($userStarts.Contains($m.Index)) { continue }
            $line = 0; if ($withLine) { $line = Get-LineNo $t $m.Index }
            Add-PatternHit $ctx $layer $locBase $line 'drive_abs_path' 'REVIEW' $variant
        }
        if ($null -ne $script:KeyPrefilter -and $script:KeyPrefilter.IsMatch($t)) {
            foreach ($k in $script:KeyPatterns) {
                foreach ($m in $k.Re.Matches($t)) {
                    $line = 0; if ($withLine) { $line = Get-LineNo $t $m.Index }
                    Add-PatternHit $ctx $layer $locBase $line $k.Name 'BLOCK' $variant
                }
            }
        }
    }
}

function Invoke-ScanText($ctx, [string]$text, [string]$enc, [string]$layer, [string]$locBase, [bool]$withLine) {
    if ([string]::IsNullOrEmpty($text)) { return }
    if ($ctx.DoValues -and $null -ne $script:ValuePrefilter) {
        Find-ValueHits $ctx $text $enc $layer $locBase $withLine
    }
    if ($ctx.DoPatterns) {
        Find-PatternHits $ctx $text $enc $layer $locBase $withLine
    }
}

function Test-Sensitive([string]$s) {
    if ([string]::IsNullOrEmpty($s)) { return $false }
    $cached = $false
    if ($script:SensCache.TryGetValue($s, [ref]$cached)) { return $cached }
    $hit = $false
    $texts = New-Object System.Collections.Generic.List[string]
    $texts.Add($s)
    foreach ($dv in (Get-DecodedViews $s)) { $texts.Add($dv[1]) }
    foreach ($t in $texts) {
        if ($hit) { break }
        if ($null -ne $script:ValuePrefilter -and $script:ValuePrefilter.IsMatch((Get-Norm $t))) { $hit = $true; break }
        $pv = Get-PatternView $t
        foreach ($m in $script:EmailRe.Matches($pv)) { if (-not (Test-EmailAllowed $m.Value)) { $hit = $true } }
        foreach ($m in $script:Ipv4Re.Matches($pv)) { if ($null -ne (Get-IpClass $m)) { $hit = $true } }
        if ($script:UsersRe.IsMatch($pv)) { $hit = $true }
        if ($null -ne $script:KeyPrefilter -and $script:KeyPrefilter.IsMatch($pv)) { $hit = $true }
    }
    if (-not $hit -and $null -ne $script:B64Re -and $script:B64Re.IsMatch($s)) { $hit = $true }
    $script:SensCache[$s] = $hit
    return $hit
}

function Get-SafePath([string]$p) {
    if ([string]::IsNullOrEmpty($p)) { return $p }
    $parts = $p.Split([char[]]@([char]'/', [char]92))
    for ($i = 0; $i -lt $parts.Count; $i++) {
        if (Test-Sensitive $parts[$i]) { $parts[$i] = '<redacted>' }
    }
    $j = $parts -join '/'
    if (Test-Sensitive $j) { return '<redacted>' }
    return $j
}

# ---------------------------------------------------------------- containers

function Test-ZipMagic([byte[]]$b) {
    return ($b.Length -ge 4 -and $b[0] -eq 0x50 -and $b[1] -eq 0x4B -and
        (($b[2] -eq 3 -and $b[3] -eq 4) -or ($b[2] -eq 5 -and $b[3] -eq 6)))
}

function Test-GzipMagic([byte[]]$b) {
    return ($b.Length -ge 3 -and $b[0] -eq 0x1F -and $b[1] -eq 0x8B -and $b[2] -eq 8)
}

function Read-Capped([System.IO.Stream]$s, [long]$cap) {
    $ms = New-Object System.IO.MemoryStream
    $buf = New-Object byte[] 65536
    while ($true) {
        $n = $s.Read($buf, 0, $buf.Length)
        if ($n -le 0) { break }
        $ms.Write($buf, 0, $n)
        if ($ms.Length -gt $cap) { return $null }
    }
    return , $ms.ToArray()
}

function Invoke-ScanContainer($ctx, [byte[]]$bytes, [string]$locBase, [int]$depth) {
    if (Test-ZipMagic $bytes) {
        $za = $null
        try {
            $ms = New-Object System.IO.MemoryStream(, $bytes)
            $za = New-Object System.IO.Compression.ZipArchive($ms, [System.IO.Compression.ZipArchiveMode]::Read)
            $entries = @($za.Entries)
        } catch {
            Add-PatternHit $ctx 'containers' $locBase 0 'unreadable_container' 'REVIEW' 'zip'
            return
        }
        try {
            foreach ($en in $entries) {
                $name = $en.FullName
                $eloc = $locBase + '!' + (Get-SafePath $name)
                Invoke-ScanText $ctx $name 'text' 'containers' ('name:' + $eloc) $false
                if ($name.EndsWith('/') -and $en.Length -eq 0) { continue }
                if ($en.Length -gt $script:MaxEntryBytes) {
                    Add-PatternHit $ctx 'containers' $eloc 0 'unscanned_container_entry' 'REVIEW' 'zip'
                    continue
                }
                $data = $null
                try {
                    $s = $en.Open()
                    try { $data = Read-Capped $s $script:MaxEntryBytes } finally { $s.Dispose() }
                } catch { $data = $null }
                if ($null -eq $data) {
                    Add-PatternHit $ctx 'containers' $eloc 0 'unscanned_container_entry' 'REVIEW' 'zip'
                    continue
                }
                Invoke-ScanContent $ctx $data 'containers' $eloc $depth
            }
        } finally { $za.Dispose() }
        return
    }
    if (Test-GzipMagic $bytes) {
        $eloc = $locBase + '!<gunzip>'
        $data = $null
        try {
            $ms = New-Object System.IO.MemoryStream(, $bytes)
            $gz = New-Object System.IO.Compression.GZipStream($ms, [System.IO.Compression.CompressionMode]::Decompress)
            try { $data = Read-Capped $gz $script:MaxEntryBytes } finally { $gz.Dispose() }
        } catch { $data = $null }
        if ($null -eq $data) {
            Add-PatternHit $ctx 'containers' $locBase 0 'unreadable_container' 'REVIEW' 'gzip'
            return
        }
        Invoke-ScanContent $ctx $data 'containers' $eloc $depth
    }
}

function Invoke-ScanContent($ctx, [byte[]]$bytes, [string]$layer, [string]$locBase, [int]$depth) {
    if ($null -eq $bytes -or $bytes.Length -eq 0) { return }
    foreach ($view in (Get-TextViews $bytes)) {
        Invoke-ScanText $ctx $view.Text $view.Enc $layer $locBase $true
    }
    if ($ctx.DoContainers -and $depth -lt 2 -and ((Test-ZipMagic $bytes) -or (Test-GzipMagic $bytes))) {
        Invoke-ScanContainer $ctx $bytes $locBase ($depth + 1)
    }
}

# ---------------------------------------------------------------- layers

function Get-WorktreePaths([string]$repo) {
    $r = Invoke-Git $repo @('ls-files', '-z', '--cached', '--others', '--exclude-standard')
    if ($r.Code -ne 0) { throw (New-Object System.InvalidOperationException('git ls-files failed')) }
    $set = New-Object 'System.Collections.Generic.HashSet[string]'
    $list = New-Object System.Collections.Generic.List[string]
    foreach ($p in $script:Utf8.GetString($r.Out).Split([char]0)) {
        if ($p.Length -gt 0 -and $set.Add($p)) { $list.Add($p) }
    }
    return , $list
}

function Get-FolderPaths([string]$root) {
    # Plain-folder variant of Get-WorktreePaths (no git): every file below root as a relative
    # path with '/' separators, sorted. The top-level .git entry is skipped. Directory links
    # (junctions, symlinks) are not entered; file links are listed (Invoke-ScanWorktree skips
    # reading them).
    $list = New-Object System.Collections.Generic.List[string]
    $stack = New-Object System.Collections.Generic.Stack[object]
    $stack.Push(@($root, ''))
    while ($stack.Count -gt 0) {
        $item = $stack.Pop()
        $di = New-Object System.IO.DirectoryInfo($item[0])
        foreach ($fi in $di.GetFileSystemInfos()) {
            if ($item[1].Length -eq 0 -and $fi.Name.Equals('.git', [System.StringComparison]::OrdinalIgnoreCase)) { continue }
            $rel = $item[1] + $fi.Name
            $attr = $fi.Attributes
            $isDir = (($attr -band [System.IO.FileAttributes]::Directory) -ne 0)
            $isLink = (($attr -band [System.IO.FileAttributes]::ReparsePoint) -ne 0)
            if ($isDir) {
                if (-not $isLink) { $stack.Push(@($fi.FullName, ($rel + '/'))) }
            } else {
                $list.Add($rel)
            }
        }
    }
    $arr = $list.ToArray()
    [Array]::Sort($arr, [StringComparer]::Ordinal)
    $out = New-Object System.Collections.Generic.List[string]
    $out.AddRange($arr)
    return , $out
}

function Invoke-ScanWorktree($ctx, [string]$repo, $paths) {
    foreach ($p in $paths) {
        $safe = Get-SafePath $p
        Invoke-ScanText $ctx $p 'text' 'worktree' ('name:' + $safe) $false
        $full = [System.IO.Path]::Combine($repo, $p.Replace('/', '\'))
        $fi = New-Object System.IO.FileInfo($full)
        if (-not $fi.Exists) { continue }
        if (($fi.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { continue }
        $bytes = $null
        try { $bytes = [System.IO.File]::ReadAllBytes($full) } catch {
            Add-PatternHit $ctx 'worktree' ('file:' + $safe) 0 'unreadable_file' 'REVIEW' 'n/a'
            continue
        }
        Invoke-ScanContent $ctx $bytes 'worktree' ('file:' + $safe) 0
    }
}

function Invoke-ScanMetaObject($ctx, [byte[]]$raw, [string]$kind, [string]$sha) {
    $short = $sha.Substring(0, [Math]::Min(12, $sha.Length))
    foreach ($view in (Get-TextViews $raw)) {
        if ($view.Enc -eq 'utf16le') { continue }
        $t = $view.Text
        $idx = $t.IndexOf("`n`n")
        $head = $t; $msg = ''
        if ($idx -ge 0) { $head = $t.Substring(0, $idx); $msg = $t.Substring($idx + 2) }
        $fields = New-Object System.Collections.Generic.List[object]
        foreach ($ln in $head.Split("`n")) {
            if ($ln.StartsWith(' ') -and $fields.Count -gt 0) {
                $fields[$fields.Count - 1][1] += "`n" + $ln.Substring(1)
                continue
            }
            $sp = $ln.IndexOf(' ')
            if ($sp -lt 0) { $fields.Add(@($ln, '')); continue }
            $fields.Add(@($ln.Substring(0, $sp), $ln.Substring($sp + 1)))
        }
        foreach ($f in $fields) {
            $name = $f[0]
            if (@('tree', 'parent', 'object', 'type') -contains $name) { continue }
            if ($name -notmatch '^[a-z0-9-]{1,32}$') { $name = 'header' }
            Invoke-ScanText $ctx $f[1] $view.Enc 'commit_meta' ($kind + ':' + $short + ':' + $name) $false
        }
        Invoke-ScanText $ctx $msg $view.Enc 'commit_meta' ($kind + ':' + $short + ':message') $false
    }
}

function Get-TreeHashLen([string]$repo) {
    $fmt = Get-GitText $repo @('rev-parse', '--show-object-format')
    if ($null -ne $fmt -and $fmt.Trim() -eq 'sha256') { return 32 }
    return 20
}

function Get-TreePaths([string]$sha, $trees, $memo, [int]$hashLen) {
    if ($memo.ContainsKey($sha)) { return , $memo[$sha] }
    $out = New-Object System.Collections.Generic.List[string]
    $memo[$sha] = $out
    if (-not $trees.ContainsKey($sha)) { return , $out }
    $b = $trees[$sha]
    $i = 0
    while ($i -lt $b.Length) {
        $sp = [Array]::IndexOf($b, [byte]32, $i)
        if ($sp -lt 0) { break }
        $mode = [System.Text.Encoding]::ASCII.GetString($b, $i, $sp - $i)
        $nul = [Array]::IndexOf($b, [byte]0, $sp + 1)
        if ($nul -lt 0) { break }
        $name = $script:Utf8.GetString($b, $sp + 1, $nul - $sp - 1)
        $hs = $nul + 1
        if ($hs + $hashLen -gt $b.Length) { break }
        $hash = [BitConverter]::ToString($b, $hs, $hashLen).Replace('-', '').ToLowerInvariant()
        $i = $hs + $hashLen
        if ($mode -eq '40000') {
            $out.Add($name)
            foreach ($sub in (Get-TreePaths $hash $trees $memo $hashLen)) { $out.Add($name + '/' + $sub) }
        } else {
            $out.Add($name)
        }
    }
    return , $out
}

function Invoke-ScanHistory($ctx, [string]$repo, [bool]$doBlobs, [bool]$doPaths, [bool]$doMeta) {
    $objs = New-Object System.Collections.Generic.List[object]
    if ($doBlobs -or $doPaths) {
        $txt = Get-GitText $repo @('rev-list', '--all', '--objects')
    } else {
        $txt = Get-GitText $repo @('rev-list', '--all')
    }
    if ($null -eq $txt) { $txt = '' }
    foreach ($ln in $txt.Split("`n")) {
        if ($ln.Length -lt 40) { continue }
        $sp = $ln.IndexOf(' ')
        if ($sp -lt 0) { $objs.Add(@($ln.Trim(), '')) } else { $objs.Add(@($ln.Substring(0, $sp), $ln.Substring($sp + 1))) }
    }
    $tagTxt = Get-GitText $repo @('for-each-ref', '--format=%(objectname) %(objecttype)')
    if ($null -ne $tagTxt) {
        foreach ($ln in $tagTxt.Split("`n")) {
            $f = $ln.Trim().Split(' ')
            if ($f.Count -eq 2 -and $f[1] -eq 'tag') { $objs.Add(@($f[0], '')) }
        }
    }
    $trees = @{}
    $commits = New-Object System.Collections.Generic.List[object]
    $done = New-Object 'System.Collections.Generic.HashSet[string]'
    if ($objs.Count -gt 0) {
        $cf = Open-CatFile $repo
        try {
            foreach ($o in $objs) {
                if (-not $done.Add($o[0])) { continue }
                $obj = Read-GitObject $cf $o[0]
                if ($null -eq $obj) { continue }
                switch ($obj.Type) {
                    'commit' {
                        $ctx.Commits++
                        $head = $script:Utf8.GetString($obj.Bytes, 0, [Math]::Min(200, $obj.Bytes.Length))
                        $tree = ''
                        if ($head.StartsWith('tree ')) { $tree = $head.Substring(5).Split("`n")[0].Trim() }
                        $commits.Add(@($o[0], $tree))
                        if ($doMeta) { Invoke-ScanMetaObject $ctx $obj.Bytes 'commit' $o[0] }
                    }
                    'tag' {
                        if ($doMeta) { Invoke-ScanMetaObject $ctx $obj.Bytes 'tag' $o[0] }
                    }
                    'tree' {
                        if ($doPaths) { $trees[$o[0]] = $obj.Bytes }
                    }
                    'blob' {
                        if ($doBlobs) {
                            $ctx.Blobs++
                            $path = $o[1]
                            if ($path.Length -eq 0) { $path = '?' }
                            $loc = 'blob:' + $o[0].Substring(0, 12) + ':' + (Get-SafePath $path)
                            Invoke-ScanContent $ctx $obj.Bytes 'history_blobs' $loc 0
                        }
                    }
                }
            }
        } finally { Close-CatFile $cf }
    }
    if ($doPaths) {
        $hashLen = Get-TreeHashLen $repo
        $memo = @{}
        $seenPaths = New-Object 'System.Collections.Generic.HashSet[string]'
        foreach ($c in $commits) {
            if ($c[1].Length -eq 0) { continue }
            foreach ($p in (Get-TreePaths $c[1] $trees $memo $hashLen)) {
                if (-not $seenPaths.Add($p)) { continue }
                $loc = 'path:' + $c[0].Substring(0, 12) + ':' + (Get-SafePath $p)
                Invoke-ScanText $ctx $p 'text' 'paths' $loc $false
            }
        }
    }
}

function Invoke-ScanRefs($ctx, [string]$repo) {
    $txt = Get-GitText $repo @('for-each-ref', '--format=%(refname)')
    if ($null -eq $txt) { return }
    foreach ($ln in $txt.Split("`n")) {
        $ref = $ln.Trim()
        if ($ref.Length -eq 0) { continue }
        Invoke-ScanText $ctx $ref 'text' 'refs' ('ref:' + (Get-SafePath $ref)) $false
    }
}

function Invoke-ScanStaged($ctx, [string]$repo) {
    $entries = New-Object System.Collections.Generic.List[object]
    $head = Invoke-Git $repo @('rev-parse', '--verify', '-q', 'HEAD')
    if ($head.Code -eq 0) {
        $r = Invoke-Git $repo @('diff', '--cached', '--raw', '-z', '--no-renames', '--no-abbrev', '--diff-filter=ACMRT')
        if ($r.Code -ne 0) { throw (New-Object System.InvalidOperationException('git diff --cached failed')) }
        $tok = $script:Utf8.GetString($r.Out).Split([char]0)
        for ($i = 0; $i -lt $tok.Count - 1; $i++) {
            if (-not $tok[$i].StartsWith(':')) { continue }
            $f = $tok[$i].Split(' ')
            $entries.Add(@($f[1], $f[3], $tok[$i + 1]))
            $i++
        }
    } else {
        $r = Invoke-Git $repo @('ls-files', '-s', '-z')
        if ($r.Code -ne 0) { throw (New-Object System.InvalidOperationException('git ls-files -s failed')) }
        foreach ($t in $script:Utf8.GetString($r.Out).Split([char]0)) {
            $tab = $t.IndexOf("`t")
            if ($tab -lt 0) { continue }
            $f = $t.Substring(0, $tab).Split(' ')
            $entries.Add(@($f[0], $f[1], $t.Substring($tab + 1)))
        }
    }
    if ($entries.Count -gt 0) {
        $cf = Open-CatFile $repo
        try {
            foreach ($e in $entries) {
                $safe = Get-SafePath $e[2]
                Invoke-ScanText $ctx $e[2] 'text' 'worktree' ('name:staged:' + $safe) $false
                if ($e[0] -eq '160000') { continue }
                $obj = Read-GitObject $cf $e[1]
                if ($null -eq $obj -or $obj.Type -ne 'blob') { continue }
                $ctx.Blobs++
                Invoke-ScanContent $ctx $obj.Bytes 'worktree' ('staged:' + $safe) 0
            }
        } finally { Close-CatFile $cf }
    }
    foreach ($pair in @(@('GIT_AUTHOR_IDENT', 'ident:author'), @('GIT_COMMITTER_IDENT', 'ident:committer'))) {
        $id = Get-GitText $repo @('var', $pair[0])
        if ($null -eq $id) {
            Add-PatternHit $ctx 'commit_meta' $pair[1] 0 'ident_unavailable' 'REVIEW' 'n/a'
            continue
        }
        Invoke-ScanText $ctx $id.Trim() 'text' 'commit_meta' $pair[1] $false
    }
}

function Get-PrecheckFailures([string]$repo, $paths) {
    $fails = New-Object System.Collections.Generic.List[string]
    $lfs = $false
    foreach ($p in $paths) {
        $leaf = $p.Substring($p.LastIndexOf('/') + 1)
        if ($leaf -ne '.gitattributes') { continue }
        $full = [System.IO.Path]::Combine($repo, $p.Replace('/', '\'))
        if (-not (Test-Path -LiteralPath $full -PathType Leaf)) { continue }
        $t = $script:Utf8.GetString([System.IO.File]::ReadAllBytes($full))
        if ($t -match '(?im)filter\s*=\s*lfs') { $lfs = $true }
    }
    if ($lfs) { $fails.Add('gitattributes_lfs') }
    if ((Test-Path -LiteralPath ([System.IO.Path]::Combine($repo, '.gitmodules'))) -or ($paths -contains '.gitmodules')) {
        $fails.Add('gitmodules_present')
    }
    $gi = [System.IO.Path]::Combine($repo, '.gitignore')
    if (-not (Test-Path -LiteralPath $gi -PathType Leaf)) {
        $fails.Add('gitignore_missing')
    } else {
        $lines = @($script:Utf8.GetString([System.IO.File]::ReadAllBytes($gi)) -split "`r?`n" | ForEach-Object { $_.Trim() })
        if (-not (@($lines | Where-Object { $_ -match '^/?\.claude(/(\*\*?)?)?$' }).Count -gt 0)) { $fails.Add('gitignore_no_claude_dir') }
        if (-not (@($lines | Where-Object { $_ -match '^/?\.env\*$' }).Count -gt 0)) { $fails.Add('gitignore_no_env_glob') }
    }
    return , $fails
}

function Invoke-FullScan($ctx, [string]$repo) {
    $paths = Get-WorktreePaths $repo
    Invoke-ScanWorktree $ctx $repo $paths
    Invoke-ScanHistory $ctx $repo $true $true $true
    Invoke-ScanRefs $ctx $repo
}

# ---------------------------------------------------------------- controls

$script:CleanEnglish = @(
    'The atom is the smallest unit of a chemical element.',
    'We made a custom checklist for the evening class.',
    'See you tomorrow at the library after lunch.',
    'The headline on the school paper was short and clear.',
    'Microsoft Defender scanned the downloaded installer.',
    'Please save your report before you close the laptop.',
    'The weather was cold, so we stayed inside and read.',
    'A strong password is long and hard to guess.',
    'The teacher asked everyone to check the file extension.',
    'Our team finished the project two days early.',
    'He forgot to charge the phone before the trip.',
    'Most links in the newsletter point to the same site.',
    'The printer on the second floor is out of paper.',
    'She keeps her notes in a plain text file.',
    'Updates usually arrive on the second Tuesday of the month.',
    'The museum opens at nine and closes at six.',
    'Read the warning carefully before you click continue.',
    'A backup copy saved the homework after the crash.',
    'The bus stop is right in front of the bakery.',
    'Customers can return the item within thirty days.',
    'The atomic clock in the lab is very accurate.',
    'Tomorrow the custom font will be installed on every desk.'
)
$script:CleanKoreanB64 = @(
    '7Jik64qY7J2AIOuCoOyUqOqwgCDrp5HslYTshJwg7IKw7LGF7ZWY6riwIOyii+yKteuLiOuLpC4K',
    '64K07J28IOyVhOy5qOyXkOuKlCDrj4TshJzqtIDsl5Ag6rCA7IScIOyxheydhCDruYzrprQg7JiI',
    '7KCV7J6F64uI64ukLgrsu7Ttk6jthLDrpbwg7Lyc6riwIOyghOyXkCDsoITsm5Ag7LyA7J2067iU',
    '7J2EIO2ZleyduO2VmOyEuOyalC4K7ZWZ7IOd65Ok7J2AIOyImOyXheydtCDrgZ3rgpjrqbQg6rO8',
    '7KCc66W8IOygnOy2nO2VqeuLiOuLpC4K7J20IO2MjOydvOydgCDri6TsmrTroZzrk5wg7Y+0642U',
    '7JeQIOyggOyepeuQmOyXiOyKteuLiOuLpC4K67O07JWIIOyXheuNsOydtO2KuOuKlCDsnpDso7wg',
    '7ZmV7J247ZWY64qUIOqyg+ydtCDsoovsirXri4jri6QuCuygkOyLrOycvOuhnCDquYDrsKXqs7wg',
    '652866m07J2EIOuoueyXiOyKteuLiOuLpC4K67KE7Iqk6rCAIOuKpuqyjCDsmYDshJwg7ZWZ6rWQ',
    '7JeQIOyhsOq4iCDriqbsl4jsirXri4jri6QuCuyDiOuhnOyatCDtlITroZzqt7jrnqjsnYQg7ISk',
    '7LmY7ZWY6riwIOyghOyXkCDstpzsspjrpbwg7ZmV7J247ZWp64uI64ukLgrruYTrsIDrsojtmLjr',
    'ipQg64uk66W4IOyCrOuejOyXkOqyjCDslYzroKQg7KO87KeAIOyViuyKteuLiOuLpC4K7KO866eQ',
    '7JeQ64qUIOqwgOyhseqzvCDtlajqu5gg6rO17JuQ7JeQIOqwlOyKteuLiOuLpC4K7J20IOusuOyE',
    'nOuKlCDsl7DsirXsmqnsnLzroZwg66eM65OgIOyYiOyLnOyeheuLiOuLpC4K66eB7YGs66W8IOuI',
    'hOultOq4sCDsoITsl5Ag7KO87IaM66W8IO2VnCDrsogg642UIOu0heuLiOuLpC4K7LKo67aAIO2M',
    'jOydvOydmCDtmZXsnqXsnpDqsIAg7J207IOB7ZWY66m0IOyXtOyngCDslYrsirXri4jri6QuCuqw',
    'leydmCDsnpDro4zripQg7IiY7JeFIOqyjOyLnO2MkOyXkOyEnCDrsJvsnYQg7IiYIOyeiOyKteuL',
    'iOuLpC4K7Luk7ZS866W8IOuniOyLnOuptOyEnCDrs7Tqs6DshJzrpbwg7KCV66as7ZaI7Iq164uI',
    '64ukLgrsi5ztl5gg6riw6rCE7JeQ64qUIOydvOywjSDsnqDsnpDrpqzsl5Ag65Oc64qUIOqyg+yd',
    'tCDsoovsirXri4jri6QuCuywveusuOydhCDsl7TslrQg67CpIOyViOydmCDqs7XquLDrpbwg67CU',
    '6r647JeI7Iq164uI64ukLgrrj4Tsm4DsnbQg7ZWE7JqU7ZWY66m0IOyWuOygnOuToOyngCDsp4jr',
    'rLjtlbQg7KO87IS47JqULgrqsrDqs7wg7ZmU66m07JeQ64qUIOyViOyghCwg7KO87J2YLCDsnITt',
    'l5jsnbQg7ZGc7Iuc65Cp64uI64ukLgo='
)

function Get-RunId {
    return ((Get-Date).ToString('yyyyMMddHHmmss') + '-' + [Guid]::NewGuid().ToString('N').Substring(0, 6))
}

function Write-Bytes([string]$path, [byte[]]$bytes) {
    $dir = [System.IO.Path]::GetDirectoryName($path)
    if (-not (Test-Path -LiteralPath $dir)) { [void](New-Item -ItemType Directory -Path $dir -Force) }
    [System.IO.File]::WriteAllBytes($path, $bytes)
}

function ConvertTo-FullWidth([string]$s) {
    $sb = New-Object System.Text.StringBuilder
    foreach ($ch in $s.ToCharArray()) {
        $c = [int]$ch
        if ($c -ge 0x21 -and $c -le 0x7E) { [void]$sb.Append([char]($c + 0xFEE0)) } else { [void]$sb.Append($ch) }
    }
    return $sb.ToString()
}

function New-ZipBytes($entries) {
    $ms = New-Object System.IO.MemoryStream
    $za = New-Object System.IO.Compression.ZipArchive($ms, [System.IO.Compression.ZipArchiveMode]::Create, $true)
    foreach ($e in $entries) {
        $en = $za.CreateEntry($e[0], [System.IO.Compression.CompressionLevel]::Optimal)
        $s = $en.Open()
        $b = $script:Utf8.GetBytes($e[1])
        $s.Write($b, 0, $b.Length)
        $s.Dispose()
    }
    $za.Dispose()
    return , $ms.ToArray()
}

function New-GzipBytes([byte[]]$data) {
    $ms = New-Object System.IO.MemoryStream
    $gz = New-Object System.IO.Compression.GZipStream($ms, [System.IO.Compression.CompressionMode]::Compress, $true)
    $gz.Write($data, 0, $data.Length)
    $gz.Dispose()
    return , $ms.ToArray()
}

function Invoke-CanaryGit([string]$dir, [string]$step, [string[]]$gitArgs, [hashtable]$envAdd) {
    $cfg = @('-c', ('core.hooksPath=' + $script:NoHooksDir), '-c', 'commit.gpgsign=false', '-c', 'tag.gpgSign=false',
        '-c', 'core.autocrlf=false', '-c', 'core.safecrlf=false', '-c', 'gc.auto=0')
    $r = Invoke-Git $dir ($cfg + $gitArgs) $envAdd
    if ($r.Code -ne 0) { throw (New-Object System.InvalidOperationException('canary build step failed: ' + $step)) }
    return $script:Utf8.GetString($r.Out)
}

function Select-CanaryValues {
    $ascii = $null; $hangul = $null
    foreach ($v in $script:Values) {
        if ($v.Grade -ne 'CANARY') { continue }
        if ($null -eq $ascii -and $v.Raw -cmatch '^[A-Za-z0-9][A-Za-z0-9_-]{4,63}$' -and $v.Raw -cmatch '[A-Za-z]') { $ascii = $v }
        if ($null -eq $hangul -and $script:HangulRe.IsMatch($v.Raw)) {
            $rt = $script:Cp949.GetString($script:Cp949.GetBytes($v.Raw))
            $nfd = $v.Raw.Normalize($script:FormD)
            if ($rt -ceq $v.Raw -and $nfd -cne $v.Raw -and $v.Raw.IndexOfAny([char[]]@([char]10, [char]13, [char]9)) -lt 0) { $hangul = $v }
        }
    }
    return @{ Ascii = $ascii; Hangul = $hangul }
}

function Build-CanaryRepo([string]$dir, [string]$srcDir, [string]$A, [string]$H) {
    [void](New-Item -ItemType Directory -Path $dir -Force)
    [void](New-Item -ItemType Directory -Path $srcDir -Force)
    $r = Invoke-Native 'git' @('-c', 'init.defaultBranch=main', 'init', '-q', $dir) $null $null
    if ($r.Code -ne 0) { throw (New-Object System.InvalidOperationException('canary build step failed: init')) }
    $files = New-Object System.Collections.Generic.List[string]
    $add = {
        param([string]$rel, [byte[]]$bytes)
        Write-Bytes ([System.IO.Path]::Combine($dir, $rel.Replace('/', '\'))) $bytes
        $files.Add($rel)
    }
    & $add '.gitignore' ($script:Utf8.GetBytes(".claude/`n.env*`n"))
    & $add 'README.txt' ($script:Utf8.GetBytes("canary control repository`n"))
    if (-not [string]::IsNullOrEmpty($A)) {
        & $add 'wt-file.txt' ($script:Utf8.GetBytes("note: $A here`n"))
        & $add ('wt-name/' + $A + '.txt') ($script:Utf8.GetBytes("name holder`n"))
        $u16 = New-Object System.Collections.Generic.List[byte]
        $u16.Add(0xFF); $u16.Add(0xFE)
        $u16.AddRange($script:Utf16.GetBytes("utf16 note $A`r`n"))
        & $add 'wt-utf16.txt' ($u16.ToArray())
        $docXml = '<?xml version="1.0" encoding="UTF-8"?><w:document><w:body><w:p><w:r><w:t>' + $A + '</w:t></w:r></w:p></w:body></w:document>'
        $ct = '<?xml version="1.0" encoding="UTF-8"?><Types><Default Extension="xml" ContentType="application/xml"/></Types>'
        & $add 'wt-zip.docx' (New-ZipBytes @(@('[Content_Types].xml', $ct), @('word/document.xml', $docXml)))
        $esc = -join @(foreach ($ch in $A.ToCharArray()) { '\u{0:x4}' -f [int]$ch })
        & $add 'wt-escaped.json' ($script:Utf8.GetBytes('{"note":"' + $esc + '"}' + "`n"))
        $up = $A.ToUpperInvariant()
        if ($up -ceq $A) { $up = $A.ToLowerInvariant() }
        & $add 'case.txt' ($script:Utf8.GetBytes("case note $up end`n"))
        $b64 = [Convert]::ToBase64String($script:Utf8.GetBytes("ab note $A end"))
        & $add 'enc-base64.txt' ($script:Utf8.GetBytes("payload $b64`n"))
        $chars = $A.ToCharArray()
        $html = -join @(for ($i = 0; $i -lt $chars.Length; $i++) {
                if ($i % 2 -eq 1) { '&#x{0:x};' -f [int]$chars[$i] } else { '&#{0};' -f [int]$chars[$i] }
            })
        & $add 'enc-html.html' ($script:Utf8.GetBytes("<p>$html</p>`n"))
        $pct = -join @(foreach ($by in $script:Utf8.GetBytes($A)) { '%{0:X2}' -f $by })
        & $add 'enc-percent.txt' ($script:Utf8.GetBytes("https://example.com/?q=$pct`n"))
        & $add 'enc-fullwidth.txt' ($script:Utf8.GetBytes('fw note ' + (ConvertTo-FullWidth $A) + " end`n"))
        & $add 'wt-gzip.txt.gz' (New-GzipBytes ($script:Utf8.GetBytes("gzip note $A end`n")))
    }
    if (-not [string]::IsNullOrEmpty($H)) {
        & $add 'wt-cp949.txt' ($script:Cp949.GetBytes("cp949 note $H end`n"))
        & $add 'enc-nfd.txt' ($script:Utf8.GetBytes('nfd note ' + $H.Normalize($script:FormD) + " end`n"))
    }
    Invoke-CanaryGit $dir 'add' (@('add', '-f', '--') + $files.ToArray()) $null | Out-Null
    $histLabel = 'hist-deleted.txt'
    $aTok = 'canary'
    if (-not [string]::IsNullOrEmpty($A)) {
        $aTok = $A
        $histSrc = [System.IO.Path]::Combine($srcDir, 'hist-deleted.txt')
        Write-Bytes $histSrc ($script:Utf8.GetBytes("deleted record $A end`n"))
        $sha = (Invoke-CanaryGit $dir 'hash-object' @('hash-object', '-w', '--no-filters', $histSrc) $null).Trim()
        Invoke-CanaryGit $dir 'update-index-add' @('update-index', '--add', '--cacheinfo', ('100644,' + $sha + ',' + $histLabel)) $null | Out-Null
    }
    $msg1 = [System.IO.Path]::Combine($srcDir, 'msg1.txt')
    $msg2 = [System.IO.Path]::Combine($srcDir, 'msg2.txt')
    $tmsg = [System.IO.Path]::Combine($srcDir, 'tagmsg.txt')
    Write-Bytes $msg1 ($script:Utf8.GetBytes("canary seed`n`nbody line $aTok`n"))
    Write-Bytes $msg2 ($script:Utf8.GetBytes("remove deleted record`n"))
    Write-Bytes $tmsg ($script:Utf8.GetBytes("tag note $aTok`n"))
    # Commit 1: author mail carries the canary (meta-author), committer name
    # carries it (meta-committer), message body carries it (meta-message).
    $id1 = @('-c', ('user.email=' + $aTok + '@canary.invalid'))
    $env1 = @{ GIT_AUTHOR_NAME = 'canary author'; GIT_COMMITTER_NAME = $aTok }
    $id2 = @('-c', ('user.email=' + $script:EmailAllow[1]))
    $env2 = @{ GIT_AUTHOR_NAME = 'canary bot'; GIT_COMMITTER_NAME = 'canary bot' }
    Invoke-CanaryGit $dir 'commit-1' ($id1 + @('commit', '-q', '--no-verify', '-F', $msg1)) $env1 | Out-Null
    if (-not [string]::IsNullOrEmpty($A)) {
        Invoke-CanaryGit $dir 'update-index-remove' @('update-index', '--force-remove', $histLabel) $null | Out-Null
    }
    Invoke-CanaryGit $dir 'commit-2' ($id2 + @('commit', '-q', '--no-verify', '--allow-empty', '-F', $msg2)) $env2 | Out-Null
    Invoke-CanaryGit $dir 'tag' ($id2 + @('tag', '-a', 'canary-tag', '-F', $tmsg)) $env2 | Out-Null
    if (-not [string]::IsNullOrEmpty($A)) {
        Invoke-CanaryGit $dir 'branch' @('update-ref', ('refs/heads/canary/' + $A), 'HEAD') $null | Out-Null
    }
}

function Test-CanaryHit($hits, [int]$line, [string]$layer, [string]$locRe, [string]$varRe) {
    foreach ($h in $hits) {
        if ($h['values_line'] -ne $line) { continue }
        if ($h['grade'] -ne 'CANARY') { continue }
        if ($h['layer'] -ne $layer) { continue }
        if ($h['location'] -cnotmatch $locRe) { continue }
        if ($varRe -and $h['variant'] -cnotmatch $varRe) { continue }
        return $true
    }
    return $false
}

function Invoke-CanaryControl([string]$base) {
    $results = [ordered]@{}
    foreach ($id in $script:CanaryIds) { $results[$id] = $false }
    $sel = Select-CanaryValues
    $A = $null; $H = $null
    if ($null -ne $sel.Ascii) { $A = $sel.Ascii.Raw }
    if ($null -ne $sel.Hangul) { $H = $sel.Hangul.Raw }
    if ($null -eq $A) { Write-Err 'leak_check: no CANARY value of form [A-Za-z0-9_-]{5,64} with a letter; all locations except wt-cp949 and enc-nfd cannot pass' }
    if ($null -eq $H) { Write-Err 'leak_check: no cp949-encodable Hangul CANARY value; wt-cp949 and enc-nfd cannot pass' }
    $dir = [System.IO.Path]::Combine($base, 'canary')
    $src = [System.IO.Path]::Combine($base, 'src')
    try {
        Build-CanaryRepo $dir $src $A $H
    } catch {
        Write-Err ('leak_check: ' + $_.Exception.Message)
        return $results
    }
    $ctx = New-ScanContext $true $false $true 'REVIEW'
    Invoke-FullScan $ctx $dir
    $hits = $ctx.Hits
    $c = '[0-9a-f]{12}'
    $spec = @(
        @('wt-file', 'A', 'worktree', '^file:wt-file\.txt:L\d+$', '^utf8/plain$'),
        @('wt-name', 'A', 'worktree', '^name:wt-name/<redacted>$', '^text/plain$'),
        @('wt-utf16', 'A', 'worktree', '^file:wt-utf16\.txt:L\d+$', '^utf16le/plain$'),
        @('wt-cp949', 'H', 'worktree', '^file:wt-cp949\.txt:L\d+$', '^cp949/plain$'),
        @('wt-zip', 'A', 'containers', '^file:wt-zip\.docx!word/document\.xml:L\d+$', '^utf8/plain$'),
        @('wt-escaped', 'A', 'worktree', '^file:wt-escaped\.json:L\d+$', '/json_escape$'),
        @('hist-deleted', 'A', 'history_blobs', ('^blob:' + $c + ':hist-deleted\.txt:L\d+$'), '^utf8/plain$'),
        @('meta-author', 'A', 'commit_meta', ('^commit:' + $c + ':author$'), ''),
        @('meta-committer', 'A', 'commit_meta', ('^commit:' + $c + ':committer$'), ''),
        @('meta-message', 'A', 'commit_meta', ('^commit:' + $c + ':message$'), ''),
        @('meta-tag', 'A', 'commit_meta', ('^tag:' + $c + ':message$'), ''),
        @('ref-branch', 'A', 'refs', '^ref:refs/heads/canary/<redacted>$', ''),
        @('case', 'A', 'worktree', '^file:case\.txt:L\d+$', '^utf8/case$'),
        @('enc-base64', 'A', 'worktree', '^file:enc-base64\.txt:L\d+$', '/base64-utf8$'),
        @('enc-html', 'A', 'worktree', '^file:enc-html\.html:L\d+$', '/html_entity$'),
        @('enc-percent', 'A', 'worktree', '^file:enc-percent\.txt:L\d+$', '/percent$'),
        @('enc-fullwidth', 'A', 'worktree', '^file:enc-fullwidth\.txt:L\d+$', '^utf8/fullwidth$'),
        @('enc-nfd', 'H', 'worktree', '^file:enc-nfd\.txt:L\d+$', '^utf8/nfd$'),
        @('wt-gzip', 'A', 'containers', '^file:wt-gzip\.txt\.gz!<gunzip>:L\d+$', '^utf8/plain$')
    )
    foreach ($s in $spec) {
        $v = $sel.Ascii
        if ($s[1] -eq 'H') { $v = $sel.Hangul }
        if ($null -eq $v) { continue }
        $results[$s[0]] = (Test-CanaryHit $hits $v.Line $s[2] $s[3] $s[4])
    }
    return $results
}

function Invoke-CleanControl([string]$base) {
    $dir = [System.IO.Path]::Combine($base, 'clean')
    [void](New-Item -ItemType Directory -Path $dir -Force)
    $en = ($script:CleanEnglish -join "`n") + "`n"
    $ko = $script:Utf8.GetString([Convert]::FromBase64String(($script:CleanKoreanB64 -join '')))
    $mixed = $script:CleanEnglish -join ' '
    $u16 = New-Object System.Collections.Generic.List[byte]
    $u16.Add(0xFF); $u16.Add(0xFE)
    $u16.AddRange($script:Utf16.GetBytes($en))
    $files = @(
        @('sentences-en.txt', $script:Utf8.GetBytes($en)),
        @('sentences-ko.txt', $script:Utf8.GetBytes($ko)),
        @('sentences-en-utf16.txt', $u16.ToArray()),
        @('sentences-ko-cp949.txt', $script:Cp949.GetBytes($ko)),
        @('paragraph.txt', $script:Utf8.GetBytes($mixed + "`n" + $ko))
    )
    $ctx = New-ScanContext $true $false $true 'REVIEW'
    foreach ($f in $files) {
        $p = [System.IO.Path]::Combine($dir, $f[0])
        Write-Bytes $p $f[1]
        Invoke-ScanContent $ctx $f[1] 'worktree' ('clean:' + $f[0]) 0
    }
    $count = 0
    $shortLines = New-Object 'System.Collections.Generic.SortedSet[int]'
    foreach ($h in $ctx.Hits) {
        if ($h['grade'] -eq 'BLOCK' -or $h['grade'] -eq 'CANARY') { $count++ }
        foreach ($v in $script:Values) {
            if ($v.Line -eq $h['values_line'] -and $v.Short) { [void]$shortLines.Add($v.Line) }
        }
        Write-Err ('leak_check: clean control hit values_line=' + $h['values_line'] + ' grade=' + $h['grade'] +
            ' variant=' + $h['variant'] + ' at ' + $h['location'])
    }
    foreach ($ln in $shortLines) {
        Write-Err ('values line ' + $ln + ': short value hit in clean control - consider REVIEW')
    }
    return $count
}

# ---------------------------------------------------------------- main

function Resolve-UserPath([string]$p) {
    return [System.IO.Path]::GetFullPath($ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($p))
}

function Test-PathInside([string]$child, [string]$parent) {
    $c = [System.IO.Path]::GetFullPath($child).TrimEnd([char[]]@([char]92, [char]'/'))
    $p = [System.IO.Path]::GetFullPath($parent).TrimEnd([char[]]@([char]92, [char]'/'))
    if ($c.Equals($p, [System.StringComparison]::OrdinalIgnoreCase)) { return $true }
    return $c.StartsWith($p + [char]92, [System.StringComparison]::OrdinalIgnoreCase)
}

function Get-RepoTop([string]$start) {
    $t = Get-GitText $start @('rev-parse', '--show-toplevel')
    if ($null -eq $t -or $t.Trim().Length -eq 0) { return $null }
    return [System.IO.Path]::GetFullPath($t.Trim().Replace('/', '\'))
}

function Write-Summary($res, [string]$mode) {
    Write-Err ('leak_check: mode=' + $mode + ' result=' + $res['result'] + ' hits=' + $res['hits'].Count +
        ' pattern_hits=' + $res['pattern_hits'].Count + ' review_items=' + $res['review_items'])
    foreach ($f in $res['precheck_failures']) { Write-Err ('  precheck failed: ' + $f) }
    foreach ($h in $res['hits']) {
        Write-Err ('  ' + $h['grade'] + ' values_line=' + $h['values_line'] + ' layer=' + $h['layer'] +
            ' variant=' + $h['variant'] + ' at ' + $h['location'])
    }
    $reviewCounts = [ordered]@{}
    foreach ($h in $res['pattern_hits']) {
        if ($h['grade'] -eq 'BLOCK') {
            Write-Err ('  BLOCK pattern=' + $h['pattern'] + ' layer=' + $h['layer'] + ' at ' + $h['location'])
        } else {
            $k = $h['pattern']
            if ($reviewCounts.Contains($k)) { $reviewCounts[$k] = $reviewCounts[$k] + 1 } else { $reviewCounts[$k] = 1 }
        }
    }
    foreach ($k in $reviewCounts.Keys) { Write-Err ('  REVIEW pattern=' + $k + ' count=' + $reviewCounts[$k]) }
    foreach ($k in $res['canary']['results'].Keys) {
        if (-not $res['canary']['results'][$k]) { Write-Err ('  canary location failed: ' + $k) }
    }
    if ($res['canary']['clean_false_hits'] -gt 0) {
        Write-Err ('  clean control false hits: ' + $res['canary']['clean_false_hits'])
    }
}

try {
    if ($script:ExtraArgs.Count -gt 0) { Exit-Usage 'unexpected arguments' }
    $hasValues = -not [string]::IsNullOrEmpty($ValuesFile)
    if ($PatternsOnly -and $hasValues) { Exit-Usage 'use either -ValuesFile or -PatternsOnly, not both' }
    if ((-not $PatternsOnly) -and (-not $hasValues)) { Exit-Usage 'one of -ValuesFile or -PatternsOnly is required' }
    if ($Staged -and -not $PatternsOnly) { Exit-Usage '-Staged is only valid with -PatternsOnly' }

    if (-not [string]::IsNullOrEmpty($Folder)) {
        # Plain-folder mode: type patterns on the files of a folder that is not a git repository.
        if (-not $PatternsOnly) { Exit-Usage '-Folder is only valid with -PatternsOnly' }
        if ($Staged) { Exit-Usage '-Folder cannot be combined with -Staged' }
        if (-not [string]::IsNullOrEmpty($RepoPath)) { Exit-Usage '-Folder cannot be combined with -RepoPath' }
        try { $dir = Resolve-UserPath $Folder } catch { Exit-Usage 'Folder could not be resolved' }
        if (-not (Test-Path -LiteralPath $dir -PathType Container)) { Exit-Usage 'Folder is not a directory' }
        $keyErr = Initialize-KeyPatterns ([System.IO.Path]::GetFullPath([System.IO.Path]::Combine($PSScriptRoot, '..', '..', 'rules', 'lists', 'key-patterns.json')))
        if ($null -ne $keyErr) { Exit-Usage $keyErr }
        $res = New-Result
        $ctx = New-ScanContext $false $true $false 'BLOCK'
        $paths = Get-FolderPaths $dir
        foreach ($f in (Get-PrecheckFailures $dir $paths)) { $res['precheck_failures'].Add($f) }
        Invoke-ScanWorktree $ctx $dir $paths
        $res['scanned_layers'].Add('worktree')
        foreach ($h in $ctx.PatternHits) { $res['pattern_hits'].Add($h) }
        $block = @($ctx.PatternHits | Where-Object { $_['grade'] -eq 'BLOCK' }).Count
        $res['review_items'] = @($ctx.PatternHits | Where-Object { $_['grade'] -eq 'REVIEW' }).Count
        if ($block -eq 0 -and $res['precheck_failures'].Count -eq 0) { $res['result'] = 'pass' } else { $res['result'] = 'fail' }
        Write-Summary $res 'patterns-folder'
        $folderCode = 1
        if ($res['result'] -eq 'pass') { $folderCode = 0 }
        Write-Result $res $folderCode
    }

    $probe = $null
    try { $probe = Invoke-Native 'git' @('--version') $null $null } catch { $probe = $null }
    if ($null -eq $probe -or $probe.Code -ne 0) { Exit-Usage 'git was not found on PATH' }

    if ([string]::IsNullOrEmpty($RepoPath)) {
        $start = [System.IO.Path]::GetFullPath([System.IO.Path]::Combine($PSScriptRoot, '..', '..'))
    } else {
        try { $start = Resolve-UserPath $RepoPath } catch { Exit-Usage 'RepoPath could not be resolved' }
    }
    if (-not (Test-Path -LiteralPath $start -PathType Container)) { Exit-Usage 'RepoPath is not a directory' }
    $repo = Get-RepoTop $start
    if ($null -eq $repo) { Exit-Usage 'RepoPath is not inside a git work tree' }

    $keyErr = Initialize-KeyPatterns ([System.IO.Path]::GetFullPath([System.IO.Path]::Combine($PSScriptRoot, '..', '..', 'rules', 'lists', 'key-patterns.json')))
    if ($null -ne $keyErr) { Exit-Usage $keyErr }

    $res = New-Result
    $headTxt = Get-GitText $repo @('rev-parse', '--verify', '-q', 'HEAD')
    if ($null -ne $headTxt) { $res['target_head'] = $headTxt.Trim() }

    if ($PatternsOnly) {
        $mode = 'patterns'
        if ($Staged) { $mode = 'patterns-staged' }
        $ctx = New-ScanContext $false $true $false 'BLOCK'
        $paths = Get-WorktreePaths $repo
        foreach ($f in (Get-PrecheckFailures $repo $paths)) { $res['precheck_failures'].Add($f) }
        if ($Staged) {
            Invoke-ScanStaged $ctx $repo
        } else {
            Invoke-ScanWorktree $ctx $repo $paths
            Invoke-ScanHistory $ctx $repo $false $false $true
        }
        $res['scanned_layers'].Add('worktree')
        $res['scanned_layers'].Add('commit_meta')
        $res['commits_scanned'] = [int]$ctx.Commits
        $res['blobs_scanned'] = [int]$ctx.Blobs
        foreach ($h in $ctx.PatternHits) { $res['pattern_hits'].Add($h) }
        $block = @($ctx.PatternHits | Where-Object { $_['grade'] -eq 'BLOCK' }).Count
        $res['review_items'] = @($ctx.PatternHits | Where-Object { $_['grade'] -eq 'REVIEW' }).Count
        $pass = ($block -eq 0 -and $res['precheck_failures'].Count -eq 0)
    } else {
        $mode = 'full'
        try { $vf = Resolve-UserPath $ValuesFile } catch { Exit-Usage 'values file path could not be resolved' }
        if (Test-PathInside $vf $repo) { Exit-Usage 'values file must be outside the scanned repository' }
        if (-not (Test-Path -LiteralPath $vf -PathType Leaf)) { Exit-Usage 'values file not found' }
        $vfTop = Get-RepoTop ([System.IO.Path]::GetDirectoryName($vf))
        if ($null -ne $vfTop -and $vfTop.Equals($repo, [System.StringComparison]::OrdinalIgnoreCase)) {
            Exit-Usage 'values file must be outside the scanned repository'
        }
        $loaded = Read-ValuesFile $vf
        if ($loaded.Bad.Count -gt 0) {
            Write-Err ('leak_check: ' + $loaded.Bad.Count + ' malformed values line(s) skipped: ' + (($loaded.Bad | ForEach-Object { [string]$_ }) -join ','))
        }
        if ($loaded.Values.Count -eq 0) { Exit-Usage 'values file has no valid lines' }
        Initialize-ValueEngine $loaded.Values

        $ctx = New-ScanContext $true $true $true 'REVIEW'
        $paths = Get-WorktreePaths $repo
        foreach ($f in (Get-PrecheckFailures $repo $paths)) { $res['precheck_failures'].Add($f) }
        Invoke-ScanWorktree $ctx $repo $paths
        Invoke-ScanHistory $ctx $repo $true $true $true
        Invoke-ScanRefs $ctx $repo
        foreach ($l in $script:AllLayers) { $res['scanned_layers'].Add($l) }
        $res['commits_scanned'] = [int]$ctx.Commits
        $res['blobs_scanned'] = [int]$ctx.Blobs
        foreach ($h in $ctx.Hits) { $res['hits'].Add($h) }
        foreach ($h in $ctx.PatternHits) { $res['pattern_hits'].Add($h) }

        $base = [System.IO.Path]::Combine([System.IO.Path]::GetTempPath(), ('pcguard-leak-' + (Get-RunId)))
        [void](New-Item -ItemType Directory -Path $base -Force)
        $script:NoHooksDir = [System.IO.Path]::Combine($base, 'nohooks')
        [void](New-Item -ItemType Directory -Path $script:NoHooksDir -Force)
        Write-Err ('leak_check: control workspace %TEMP%\' + [System.IO.Path]::GetFileName($base) + ' (left in place)')
        $res['canary']['results'] = Invoke-CanaryControl $base
        $res['canary']['clean_false_hits'] = [int](Invoke-CleanControl $base)

        $blockValues = @($ctx.Hits | Where-Object { $_['grade'] -eq 'BLOCK' -or $_['grade'] -eq 'CANARY' }).Count
        $blockPatterns = @($ctx.PatternHits | Where-Object { $_['grade'] -eq 'BLOCK' }).Count
        $res['review_items'] = @($ctx.Hits | Where-Object { $_['grade'] -eq 'REVIEW' }).Count +
            @($ctx.PatternHits | Where-Object { $_['grade'] -eq 'REVIEW' }).Count
        $canaryOk = $true
        foreach ($id in $script:CanaryIds) { if (-not $res['canary']['results'][$id]) { $canaryOk = $false } }
        $pass = ($blockValues -eq 0 -and $blockPatterns -eq 0 -and $res['precheck_failures'].Count -eq 0 -and
            $canaryOk -and $res['canary']['clean_false_hits'] -eq 0)
    }

    if ($pass) { $res['result'] = 'pass' } else { $res['result'] = 'fail' }
    Write-Summary $res $mode
    $code = 1
    if ($pass) { $code = 0 }
    Write-Result $res $code
} catch {
    $line = 0
    if ($null -ne $_.InvocationInfo) { $line = $_.InvocationInfo.ScriptLineNumber }
    Write-Err ('leak_check: internal error ' + $_.Exception.GetType().Name + ' at script line ' + $line)
    $r = New-Result
    $r['result'] = 'fail'
    [Console]::Out.Write((ConvertTo-JsonText $r) + "`n")
    [Console]::Out.Flush()
    exit 1
}
