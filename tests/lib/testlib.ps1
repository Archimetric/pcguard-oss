# testlib.ps1 - minimal test helpers for Windows PowerShell 5.1 (no Pester).
#
# Usage in a test file (dot-source it):
#   . (Join-Path $PSScriptRoot 'lib\testlib.ps1')
#   Invoke-Case 'name' { Assert-True ($x -eq 1) 'x should be 1' }
#   Complete-Tests
#
# Contract (tests/run.ps1 depends on it):
#   Invoke-Case '<name>' { block }   prints "PASS <name>" or "FAIL <name>: <message>"
#   Assert-True <bool> '<msg>'       throws <msg> unless the value is exactly $true (never echoes values)
#   Assert-Equal <exp> <act> '<msg>' throws <msg> plus expected/actual when they differ
#   Complete-Tests                   prints "RESULT pass=N fail=M", exit 0 if M is 0, else exit 1
#
# This file must stay pure ASCII. Korean text lives only in UTF-8 JSON data.

# Same modules as the real runtime: do not let a PowerShell 7 module path leak in.
try {
    $machinePath = [Environment]::GetEnvironmentVariable('PSModulePath', 'Machine')
    if ($machinePath) { $env:PSModulePath = $machinePath }
} catch { }

# Emit UTF-8 without BOM so the runner can decode Korean messages correctly.
try { [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false) } catch { }

$global:PcgTestPass = 0
$global:PcgTestFail = 0

function Format-OneLine {
    param([object]$Text)
    $s = [string]$Text
    $s = $s -replace "`r`n", ' | '
    $s = $s -replace "`n", ' | '
    $s = $s -replace "`r", ' | '
    return $s
}

function Invoke-Case {
    param(
        [Parameter(Mandatory = $true, Position = 0)][string]$Name,
        [Parameter(Mandatory = $true, Position = 1)][scriptblock]$Block
    )
    $oldPref = $ErrorActionPreference
    $ErrorActionPreference = 'Stop'
    try {
        & $Block | Out-Null
        $global:PcgTestPass++
        Write-Host ('PASS ' + $Name)
    } catch {
        $global:PcgTestFail++
        $msg = $_.Exception.Message
        if ([string]::IsNullOrEmpty($msg)) { $msg = [string]$_ }
        Write-Host ('FAIL ' + $Name + ': ' + (Format-OneLine $msg))
    } finally {
        $ErrorActionPreference = $oldPref
    }
}

function Assert-True {
    param(
        [Parameter(Position = 0)][object]$Condition,
        [Parameter(Position = 1)][string]$Message = 'assertion failed'
    )
    # The message is printed as-is and nothing else: callers may use messages
    # that must not echo test values.
    if (-not (($Condition -is [bool]) -and ($Condition -eq $true))) {
        throw $Message
    }
}

function ConvertTo-CompareText {
    param([object]$Value)
    if ($null -eq $Value) { return '<null>' }
    if ($Value -is [System.Array]) {
        $parts = @()
        foreach ($item in $Value) { $parts += (ConvertTo-CompareText $item) }
        return '[' + ($parts -join ', ') + ']'
    }
    return [string]$Value
}

function Assert-Equal {
    param(
        [Parameter(Position = 0)][object]$Expected,
        [Parameter(Position = 1)][object]$Actual,
        [Parameter(Position = 2)][string]$Message = 'values differ'
    )
    $expText = ConvertTo-CompareText $Expected
    $actText = ConvertTo-CompareText $Actual
    $same = $false
    if (($null -eq $Expected) -or ($null -eq $Actual)) {
        $same = (($null -eq $Expected) -and ($null -eq $Actual))
    } elseif (($Expected -is [System.Array]) -or ($Actual -is [System.Array])) {
        $same = ($expText -ceq $actText)
    } elseif (($Expected -is [string]) -and ($Actual -is [string])) {
        $same = ($Expected -ceq $Actual)
    } else {
        $same = ($Expected -eq $Actual)
    }
    if (-not $same) {
        throw ($Message + ' (expected=' + $expText + ', actual=' + $actText + ')')
    }
}

function Remove-TestTree {
    # Deletes a folder tree. A reparse point (junction, symbolic link) is deleted as a link; its target is not touched.
    param([System.IO.DirectoryInfo]$Dir)
    foreach ($item in $Dir.GetFileSystemInfos()) {
        $isDir = (($item.Attributes -band [System.IO.FileAttributes]::Directory) -ne 0)
        if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            if ($isDir) { [System.IO.Directory]::Delete($item.FullName, $false) } else { [System.IO.File]::Delete($item.FullName) }
        } elseif ($isDir) {
            Remove-TestTree $item
        } else {
            if (($item.Attributes -band [System.IO.FileAttributes]::ReadOnly) -ne 0) { $item.Attributes = [System.IO.FileAttributes]::Normal }
            $item.Delete()
        }
    }
    if (($Dir.Attributes -band [System.IO.FileAttributes]::ReadOnly) -ne 0) { $Dir.Attributes = [System.IO.FileAttributes]::Directory }
    $Dir.Delete()
}

function Remove-TestFolder {
    # Removes a folder this test made, under the same conditions as run.ps1: a name with a run id of its own, directly
    # under %TEMP%, no link. Returns '' when it is gone, otherwise the reason why it stays.
    param([string]$Path)
    $full = [System.IO.Path]::GetFullPath($Path)
    if ([System.IO.Path]::GetFileName($full) -cnotmatch '^pcguard-(test|selfcheck|eicar|leak)-([0-9]{8}-?[0-9]{6}-[0-9a-f]{6}|[0-9a-f]{8})$') { return 'unexpected folder name' }
    if ([System.IO.Path]::GetDirectoryName($full) -ine [System.IO.Path]::GetFullPath($env:TEMP).TrimEnd('\')) { return 'not directly under TEMP' }
    for ($try = 0; $try -lt 10; $try++) {
        $dir = New-Object System.IO.DirectoryInfo($full)
        if (-not $dir.Exists) { return '' }
        if (($dir.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { return 'it is a link' }
        try { Remove-TestTree $dir; return '' } catch { [System.Threading.Thread]::Sleep(300) }
    }
    return 'some files could not be removed'
}

# Folders under %TEMP% that a test has made besides its work folder; Complete-Tests removes them.
$global:PcgTestFolders = New-Object 'System.Collections.Generic.List[string]'

function Complete-Tests {
    $p = $global:PcgTestPass
    $f = $global:PcgTestFail
    # Under run.ps1 the work folder belongs to the runner. A test that was started by itself has made its own; its path
    # is in one of these variables.
    $folders = @($global:PcgTestFolders)
    if ([string]::IsNullOrEmpty($env:PCGUARD_TEST_TMP)) {
        foreach ($name in @('TmpBase', 'Work', 'SelfRoot', 'tmp')) {
            $v = Get-Variable -Name $name -Scope Script -ValueOnly -ErrorAction SilentlyContinue
            if (($v -is [string]) -and ($v -match '\\pcguard-(test|selfcheck)-[^\\]+$')) { $folders += $v }
        }
    }
    foreach ($folder in $folders) {
        $why = Remove-TestFolder $folder
        if ($why.Length -gt 0) { Write-Host ('KEPT ' + [System.IO.Path]::GetFileName($folder) + ' (' + $why + ')') }
    }
    Write-Host ('RESULT pass=' + $p + ' fail=' + $f)
    if ($f -eq 0) { exit 0 } else { exit 1 }
}
