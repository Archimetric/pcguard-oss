# python.ps1 - optional Python deep analysis of VBA macros (C2-PY, FC-11) (Windows PowerShell 5.1).
#
# The ONLY engine file allowed to start a process. It starts exactly two
# kinds of command line, both built here from constants:
#   discovery : <first 'python' on PATH> -I -S -c "<fixed probe>"   (5 s cap)
#   analysis  : <sys.executable from discovery> -I -S "<root>\engine\py\vba_scan.py" "<target>"
# No shell is involved (UseShellExecute = false), the target path is passed
# as one quoted argument (never parsed by a command interpreter) and only the
# process started here is ever killed (on time-out).
# Discovery accepts Python only when the probe prints a version >= 3.8 and
# an existing sys.executable (.exe); a Store stub fails the probe. Where the
# executable lives (for example WindowsApps) does not matter. The result is
# cached per process.
#
# The stage runs only when an earlier stage found a VBA project
# ($ctx.Extra['VbaFound'], set with F-OFF-01). Without Python - or when it
# fails, times out or answers something that is not the agreed JSON line -
# exactly one not_checked line is added and nothing else changes, so every
# other finding is the same with or without Python.
#   F-OFF-03  merged from the module output through the normal rule lookup
# This file must stay pure ASCII.

$script:PcgPyProbeArgs = '-I -S -c "import sys;print(sys.version_info[:2], sys.executable)"'
$script:PcgPyProbeTimeoutMs = 5000
$script:PcgPyMaxModuleMs = 25000
$script:PcgPyMinModuleMs = 1000
$script:PcgPyMaxOutputChars = 65536
$script:PcgPyAllowedRules = @('F-OFF-03')
$script:PcgPyKnownCodes = @('vba_parse_error', 'vba_too_large', 'vba_timeout', 'module_decompress_error', 'not_a_container', 'vba_read_error')
$script:PcgPyDiscovery = $null

function Get-PcgPyModulePath {
    # Fixed path of the analysis module: <root>\engine\py\vba_scan.py.
    return (Join-Path (Join-Path (Split-Path -Parent $PSScriptRoot) 'py') 'vba_scan.py')
}

function ConvertTo-PcgPyArgument {
    # One command-line argument in double quotes (CommandLineToArgvW rules).
    # Windows paths cannot hold '"'; such a value is refused ($null).
    param([string]$Value)
    if ([string]::IsNullOrEmpty($Value) -or ($Value.IndexOf([char]34) -ge 0)) { return $null }
    $v = $Value
    $tail = 0
    while (($tail -lt $v.Length) -and ($v[$v.Length - 1 - $tail] -eq [char]92)) { $tail++ }
    if ($tail -gt 0) { $v = $v + ([string][char]92 * $tail) }
    return ([string][char]34 + $v + [string][char]34)
}

function Invoke-PcgPyProcess {
    # Internal: starts FileName with Arguments, no window, no shell; reads
    # stdout and stderr asynchronously; kills only this process on time-out.
    # Returns @{ Started; TimedOut; ExitCode; Out }.
    param([string]$FileName, [string]$Arguments, [int]$TimeoutMs, [string]$WorkDir)
    $res = @{ Started = $false; TimedOut = $false; ExitCode = -1; Out = '' }
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $FileName
    $psi.Arguments = $Arguments
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.ErrorDialog = $false
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.StandardOutputEncoding = New-Object System.Text.UTF8Encoding($false)
    $psi.StandardErrorEncoding = New-Object System.Text.UTF8Encoding($false)
    if (-not [string]::IsNullOrEmpty($WorkDir)) { $psi.WorkingDirectory = $WorkDir }
    $proc = $null
    try {
        $proc = [System.Diagnostics.Process]::Start($psi)
        if ($null -eq $proc) { return $res }
        $res.Started = $true
        try { $proc.StandardInput.Close() } catch { }
        $outTask = $proc.StandardOutput.ReadToEndAsync()
        $errTask = $proc.StandardError.ReadToEndAsync()
        if (-not $proc.WaitForExit([Math]::Max(1, $TimeoutMs))) {
            $res.TimedOut = $true
            try { $proc.Kill() } catch { }
            try { [void]$proc.WaitForExit(2000) } catch { }
            return $res
        }
        $proc.WaitForExit()
        try { if ($outTask.Wait(2000)) { $res.Out = [string]$outTask.Result } } catch { }
        try { [void]$errTask.Wait(2000) } catch { }
        $res.ExitCode = $proc.ExitCode
        return $res
    } catch {
        return $res
    } finally {
        if ($null -ne $proc) { $proc.Dispose() }
    }
}

function Get-PcgPython {
    # Discovery (cached per process). Returns @{ Ok; Exe }.
    if ($null -ne $script:PcgPyDiscovery) { return $script:PcgPyDiscovery }
    $found = @{ Ok = $false; Exe = $null }
    try {
        $hit = Get-Command -Name 'python' -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($null -ne $hit) {
            $r = Invoke-PcgPyProcess -FileName ([string]$hit.Source) -Arguments $script:PcgPyProbeArgs -TimeoutMs $script:PcgPyProbeTimeoutMs -WorkDir $env:SystemRoot
            if ($r.Started -and (-not $r.TimedOut) -and ($r.ExitCode -eq 0)) {
                $line = ([string]$r.Out -split "`r?`n")[0].Trim()
                $m = [regex]::Match($line, '^\((\d+), (\d+)\) (.+)$')
                if ($m.Success) {
                    $major = [int]$m.Groups[1].Value
                    $minor = [int]$m.Groups[2].Value
                    $exe = $m.Groups[3].Value.Trim()
                    $versionOk = (($major -gt 3) -or (($major -eq 3) -and ($minor -ge 8)))
                    if ($versionOk -and $exe.EndsWith('.exe', [System.StringComparison]::OrdinalIgnoreCase) -and [System.IO.Path]::IsPathRooted($exe) -and [System.IO.File]::Exists($exe)) {
                        $found = @{ Ok = $true; Exe = $exe }
                    }
                }
            }
        }
    } catch {
        $found = @{ Ok = $false; Exe = $null }
    }
    $script:PcgPyDiscovery = $found
    return $found
}

function ConvertFrom-PcgPyOutput {
    # Internal: strict check of the module's one JSON line. Returns
    # @{ Ok; Findings (@{RuleId; Evidence}[]); Codes (string[]) }.
    param([string]$Text)
    $bad = @{ Ok = $false; Findings = @(); Codes = @() }
    if ([string]::IsNullOrEmpty($Text) -or ($Text.Length -gt $script:PcgPyMaxOutputChars)) { return $bad }
    $lines = @($Text -split "`r?`n" | Where-Object { $_.Length -gt 0 })
    if ($lines.Count -ne 1) { return $bad }
    $line = $lines[0]
    if (-not ($line.StartsWith('{') -and $line.EndsWith('}'))) { return $bad }
    $o = $null
    try { $o = ConvertFrom-Json -InputObject $line } catch { return $bad }
    if ($null -eq $o) { return $bad }
    if (([string](Get-PcgField -Object $o -Name 'schema_version')) -cne '1') { return $bad }
    if (([string](Get-PcgField -Object $o -Name 'module')) -cne 'vba_scan') { return $bad }
    if (-not ((Get-PcgField -Object $o -Name 'vba_found') -is [bool])) { return $bad }
    $findings = @()
    foreach ($f in @(Get-PcgField -Object $o -Name 'findings')) {
        if ($null -eq $f) { continue }
        $id = Get-PcgField -Object $f -Name 'rule_id'
        $evi = Get-PcgField -Object $f -Name 'evidence'
        if (-not (($id -is [string]) -and ($evi -is [string]))) { return $bad }
        if ($script:PcgPyAllowedRules -cnotcontains $id) { return $bad }
        $findings += , @{ RuleId = $id; Evidence = $evi }
    }
    $codes = @()
    foreach ($c in @(Get-PcgField -Object $o -Name 'not_checked')) {
        if ($null -eq $c) { continue }
        if (-not ($c -is [string])) { return $bad }
        $codes += $c
    }
    $err = Get-PcgField -Object $o -Name 'error'
    if (($null -ne $err) -and (-not ($err -is [string]))) { return $bad }
    if (($null -ne $err) -and ($codes.Count -eq 0)) { $codes += 'module_error' }
    return @{ Ok = $true; Findings = $findings; Codes = $codes }
}

function Invoke-PcgPyVbaScan {
    # Runs the module on one file. ModulePath is fixed in production; tests
    # may point it at another .py to exercise the time-out path.
    # Returns @{ Ok; Findings; NotCheckedKeys (message keys) }.
    param($Ctx, [string]$TargetPath, [string]$ModulePath = '')
    if ([string]::IsNullOrEmpty($ModulePath)) { $ModulePath = Get-PcgPyModulePath }
    $fail = @{ Ok = $false; Findings = @(); NotCheckedKeys = @() }
    $py = Get-PcgPython
    if (-not $py.Ok) { $fail.NotCheckedKeys = @('nc.py_missing'); return $fail }
    if (-not [System.IO.File]::Exists($ModulePath)) { $fail.NotCheckedKeys = @('nc.py_failed'); return $fail }
    try { $TargetPath = [System.IO.Path]::GetFullPath($TargetPath) } catch { $fail.NotCheckedKeys = @('nc.py_failed'); return $fail }
    $qModule = ConvertTo-PcgPyArgument -Value $ModulePath
    $qTarget = ConvertTo-PcgPyArgument -Value $TargetPath
    if (($null -eq $qModule) -or ($null -eq $qTarget)) { $fail.NotCheckedKeys = @('nc.py_failed'); return $fail }
    $left = [long](Get-PcgFileRemainingMs -Ctx $Ctx) - 500
    if ($left -lt $script:PcgPyMinModuleMs) { $fail.NotCheckedKeys = @('nc.py_timeout'); return $fail }
    $timeout = [int][Math]::Min([long]$script:PcgPyMaxModuleMs, $left)
    $r = Invoke-PcgPyProcess -FileName $py.Exe -Arguments ('-I -S ' + $qModule + ' ' + $qTarget) -TimeoutMs $timeout -WorkDir (Split-Path -Parent $ModulePath)
    if (-not $r.Started) { $fail.NotCheckedKeys = @('nc.py_failed'); return $fail }
    if ($r.TimedOut) { $fail.NotCheckedKeys = @('nc.py_timeout'); return $fail }
    if ($r.ExitCode -ne 0) { $fail.NotCheckedKeys = @('nc.py_failed'); return $fail }
    $parsed = ConvertFrom-PcgPyOutput -Text $r.Out
    if (-not $parsed.Ok) { $fail.NotCheckedKeys = @('nc.py_failed'); return $fail }
    $keys = @()
    foreach ($c in $parsed.Codes) {
        $k = 'nc.py_failed'
        if ($script:PcgPyKnownCodes -ccontains $c) { $k = 'nc.py.' + $c }
        if ($keys -cnotcontains $k) { $keys += $k }
    }
    return @{ Ok = $true; Findings = $parsed.Findings; NotCheckedKeys = $keys }
}

function Invoke-PcgFileStagePython {
    param($Ctx)
    if ($true -ne $Ctx.Extra['VbaFound']) { return }
    if ($Ctx.InMemory -or [string]::IsNullOrEmpty($Ctx.Path)) {
        Add-PcgFileNotChecked -Ctx $Ctx -Key 'nc.py_memory'
        return
    }
    $r = Invoke-PcgPyVbaScan -Ctx $Ctx -TargetPath $Ctx.Path
    foreach ($f in $r.Findings) {
        Add-PcgFileFinding -Ctx $Ctx -RuleId ([string]$f.RuleId) -Evidence (ConvertTo-PcgFileEvidenceText -Text ([string]$f.Evidence) -MaxLength 180)
    }
    foreach ($k in $r.NotCheckedKeys) { Add-PcgFileNotChecked -Ctx $Ctx -Key $k }
}
