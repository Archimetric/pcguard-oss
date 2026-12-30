# t_redact_text.ps1 - engine\redact.ps1 on txt, md, csv, tsv (03-features 5.7, PW-01..PW-05, PW-10, PW-11, PW-13..PW-15).
#
# Black box: every case runs the command line in a child powershell.exe and looks at the files. All values are made
# up; Korean is written as \uXXXX, the at sign as {at}. Failure messages never quote outputs or documents.
# This file must stay pure ASCII.

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'lib\testlib.ps1')
$Root = Split-Path -Parent $PSScriptRoot
$Script = Join-Path $Root 'engine\redact.ps1'
$PsExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$TmpBase = $env:PCGUARD_TEST_TMP
$OwnTmp = [string]::IsNullOrEmpty($TmpBase)
if ($OwnTmp) { $TmpBase = Join-Path $env:TEMP ('pcguard-test-' + [Guid]::NewGuid().ToString('N').Substring(0, 8)) }
$Work = Join-Path $TmpBase 'redact-text'
$HomeDir = Join-Path $Work 'state'
New-Item -ItemType Directory -Force -Path $HomeDir | Out-Null
$Utf8 = New-Object System.Text.UTF8Encoding($false)
$script:No = 0
$script:MoreEnv = @{}

function X {
    param([string]$Text)
    return [regex]::Unescape($Text).Replace('{at}', [string][char]64)
}

function New-Dir {
    $script:No++
    $d = Join-Path $Work ('c' + $script:No)
    New-Item -ItemType Directory -Force -Path $d | Out-Null
    return $d
}

function Invoke-Redact {
    param([string]$ArgText, [string]$Lang = 'ko', [string]$Cwd = $Work)
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $PsExe
    $psi.Arguments = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + $Script + '" ' + $ArgText
    $psi.WorkingDirectory = $Cwd
    $psi.UseShellExecute = $false; $psi.CreateNoWindow = $true
    $psi.RedirectStandardInput = $true; $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true
    $psi.StandardOutputEncoding = $Utf8; $psi.StandardErrorEncoding = $Utf8
    $psi.EnvironmentVariables['PCGUARD_HOME'] = $HomeDir
    $psi.EnvironmentVariables['PCGUARD_TEST_LANG'] = $Lang
    foreach ($k in $script:MoreEnv.Keys) { $psi.EnvironmentVariables[$k] = $script:MoreEnv[$k] }
    $proc = [System.Diagnostics.Process]::Start($psi)
    $proc.StandardInput.Close()
    $o = $proc.StandardOutput.ReadToEndAsync()
    $e = $proc.StandardError.ReadToEndAsync()
    if (-not $proc.WaitForExit(170000)) { try { $proc.Kill() } catch { }; throw 'redact.ps1 did not end' }
    $r = @{ Code = $proc.ExitCode; Out = $o.Result; Err = $e.Result; Json = $null }
    if ($r.Out.Trim().Length -gt 0) { $r.Json = ConvertFrom-Json -InputObject $r.Out }
    return $r
}

function Get-Events {
    $p = Join-Path $HomeDir 'logs\events.jsonl'
    if (-not (Test-Path -LiteralPath $p)) { return , @() }
    return , @([System.IO.File]::ReadAllLines($p) | Where-Object { $_.Length -gt 0 } | ForEach-Object { ConvertFrom-Json -InputObject $_ })
}

function Get-Names { param([string]$Dir) return (@(Get-ChildItem -LiteralPath $Dir -Force | ForEach-Object { $_.Name } | Sort-Object) -join '|') }

function Assert-Copy {
    # Runs one file and compares the copy byte for byte. Returns the JSON.
    param([string]$Name, [byte[]]$In, [byte[]]$Want, [string]$Lang = 'ko')
    $d = New-Dir
    $p = Join-Path $d $Name
    [System.IO.File]::WriteAllBytes($p, $In)
    $r = Invoke-Redact ('-Path "' + $p + '" -Json') $Lang
    Assert-Equal 0 $r.Code 'exit code'
    Assert-Equal 0 $r.Err.Length 'stderr'
    $copy = Join-Path $d ([System.IO.Path]::GetFileNameWithoutExtension($Name) + '.redacted' + [System.IO.Path]::GetExtension($Name))
    Assert-Equal $copy $r.Json.output_path 'output_path'
    Assert-Equal ([Convert]::ToBase64String($In) -ceq [Convert]::ToBase64String([System.IO.File]::ReadAllBytes($p))) $true 'the original is unchanged'
    Assert-Equal ([Convert]::ToBase64String($Want) -ceq [Convert]::ToBase64String([System.IO.File]::ReadAllBytes($copy))) $true 'the copy has exactly the expected bytes'
    return $r.Json
}

$Sample = X '\uD68C\uC758 \uBA54\uBAA8\r\n\uC8FC\uBBFC\uBC88\uD638 370115-3234564, \uC804\uD654 010-0123-4567\r\n\uBA54\uC77C student.test{at}example.com \uCE74\uB4DC 4111-1111-1111-1111\n\uC0AC\uC5C5\uC790 001-23-45673 \uC678\uAD6D\uC778 370115-7234567\r\n\uC2E0\uD55C\uC740\uD589 110-012-345678 \uB300\uD45C 1588-0123\r\n\uC131\uBA85: \uAE40\uD559\uC0DD'
$Masked = X '\uD68C\uC758 \uBA54\uBAA8\r\n\uC8FC\uBBFC\uBC88\uD638 [\uC8FC\uBBFC\uBC88\uD638], \uC804\uD654 [\uC804\uD654]\r\n\uBA54\uC77C [\uC774\uBA54\uC77C] \uCE74\uB4DC [\uCE74\uB4DC\uBC88\uD638]\n\uC0AC\uC5C5\uC790 [\uC0AC\uC5C5\uC790\uBC88\uD638] \uC678\uAD6D\uC778 [\uC678\uAD6D\uC778\uBC88\uD638]\r\n\uC2E0\uD55C\uC740\uD589 [\uACC4\uC88C\uBC88\uD638] \uB300\uD45C [\uC804\uD654]\r\n\uC131\uBA85: [\uC774\uB984]'

Invoke-Case 'PW-10 output shape, counts, notes, one event row without values' {
    $before = (Get-Events).Count
    $j = Assert-Copy 'memo.txt' $Utf8.GetBytes($Sample) $Utf8.GetBytes($Masked)
    Assert-Equal 'schema_version,tool,engine_version,checked_at,output_name,output_path,counts,total,original_unchanged,verified,not_checked,review_spots,review_total,notes' (@($j.PSObject.Properties | ForEach-Object { $_.Name }) -join ',') 'fields'
    Assert-Equal 'redact' $j.tool 'tool'
    Assert-Equal 'memo.redacted.txt' $j.output_name 'output_name'
    Assert-Equal 'RRN,FRN,CARD,BRN,EMAIL,PHONE,ACCT,NAME,ADDR' (@($j.counts.PSObject.Properties | ForEach-Object { $_.Name }) -join ',') 'kinds'
    Assert-Equal '1/0 1/0 1/0 1/0 1/0 1/1 1/0 1/0 0/0' (@($j.counts.PSObject.Properties | ForEach-Object { [string]$_.Value.certain + '/' + $_.Value.possible }) -join ' ') 'counts'
    Assert-Equal 9 $j.total 'total'
    Assert-True ($j.original_unchanged -is [bool]) 'original_unchanged is a bool'
    Assert-Equal $true $j.original_unchanged 'original_unchanged'
    Assert-Equal $true $j.verified 'verified'
    Assert-Equal 1 @($j.not_checked).Count 'not_checked holds the note about names and addresses (PN-04)'
    Assert-True (@($j.notes).Count -ge 1) 'notes'
    Assert-True ($j.review_spots -is [System.Array]) 'review_spots is an array'
    Assert-Equal 0 $j.review_total 'nothing to check'
    Assert-True (@($j.notes)[0].StartsWith((X '\uAE00 \uC18D \uC774\uB984\uC740 \uB300\uBD80\uBD84 \uB0A8\uC544 \uC788\uC744 \uC218 \uC788\uC2B5\uB2C8\uB2E4. \uC774\uB984 \uBAA9\uB85D \uD30C\uC77C\uC744 \uD568\uAED8 \uC8FC\uBA74'))) 'PW-16 the hint at the name list'
    $ev = Get-Events
    Assert-Equal ($before + 1) $ev.Count 'one event row'
    $last = $ev[$ev.Count - 1]
    Assert-Equal 'redact' $last.kind 'kind'
    Assert-Equal 9 $last.count 'count'
    Assert-Equal '.txt' $last.target_ext 'target_ext'
    # The event writer drops rule ids it does not know. As soon as it knows the P- ids they must all be here.
    . (Join-Path $Root 'engine\common\common.ps1')
    if ($null -ne (Get-PcgEventRuleId -Value 'P-RRN-01')) {
        Assert-Equal 'P-ACCT-01,P-BRN-01,P-CARD-01,P-FRN-01,P-MAIL-01,P-NAME-01,P-RRN-01,P-TEL-01' ((@($last.rule_ids) | Sort-Object) -join ',') 'rule_ids'
    } else {
        Write-Host 'INFO events.ps1 does not accept P- rule ids yet: rule_ids stays empty'
        Assert-Equal 0 @($last.rule_ids).Count 'rule_ids'
    }
}

Invoke-Case 'PW-05 encodings stay: UTF-8 with mark, UTF-16 LE and BE with mark, UTF-16 LE without, cp949' {
    $cp = [System.Text.Encoding]::GetEncoding(949)
    $le = New-Object System.Text.UnicodeEncoding($false, $false)
    $be = New-Object System.Text.UnicodeEncoding($true, $false)
    [void](Assert-Copy 'a.txt' ([byte[]](@(0xEF, 0xBB, 0xBF) + $Utf8.GetBytes($Sample))) ([byte[]](@(0xEF, 0xBB, 0xBF) + $Utf8.GetBytes($Masked))))
    [void](Assert-Copy 'a.txt' ([byte[]](@(0xFF, 0xFE) + $le.GetBytes($Sample))) ([byte[]](@(0xFF, 0xFE) + $le.GetBytes($Masked))))
    [void](Assert-Copy 'a.md' ([byte[]](@(0xFE, 0xFF) + $be.GetBytes($Sample))) ([byte[]](@(0xFE, 0xFF) + $be.GetBytes($Masked))))
    [void](Assert-Copy 'a.txt' $le.GetBytes($Sample) $le.GetBytes($Masked))
    [void](Assert-Copy 'a.txt' $cp.GetBytes($Sample) $cp.GetBytes($Masked))
}

Invoke-Case 'PW-13 UTF-16 without a mark: big and little endian, Korean and English, short texts; old Mac line ends' {
    $le = New-Object System.Text.UnicodeEncoding($false, $false)
    $be = New-Object System.Text.UnicodeEncoding($true, $false)
    foreach ($e in @($le, $be)) {
        foreach ($c in @(@('call 010-0123-4567 now', 'call [\uC804\uD654] now'), @('\uC131\uBA85: \uAC15\uD558\uB298\r\n\uC804\uD654: 010-0123-4567\r\n', '\uC131\uBA85: [\uC774\uB984]\r\n\uC804\uD654: [\uC804\uD654]\r\n'), @('010-0123-4567', '[\uC804\uD654]'))) {
            [void](Assert-Copy 'a.txt' $e.GetBytes((X $c[0])) $e.GetBytes((X $c[1])))
        }
    }
    [void](Assert-Copy 'a.csv' $Utf8.GetBytes((X '\uC774\uB984,\uC804\uD654\r\uAC15\uD558\uB298,010-0123-4567\r')) $Utf8.GetBytes((X '\uC774\uB984,\uC804\uD654\r[\uC774\uB984],[\uC804\uD654]\r')))
}

Invoke-Case 'PW-14 %NAME% in a path is the environment variable, also for the name list; an existing file with percent signs comes first' {
    $d = New-Dir
    [System.IO.File]::WriteAllText((Join-Path $d 'a.txt'), (X '\uAC15\uD558\uB298 010-0123-4567'), $Utf8)
    [System.IO.File]::WriteAllText((Join-Path $d 'n.txt'), (X '\uAC15\uD558\uB298'), $Utf8)
    [System.IO.File]::WriteAllText((Join-Path $d '%TEMP%.txt'), '010-0123-4567', $Utf8)
    $script:MoreEnv = @{ PCG_TEST_DIR = $d }
    try {
        $r = Invoke-Redact '-Path "%PCG_TEST_DIR%\a.txt" -NamesFile "%PCG_TEST_DIR%\n.txt"'
        Assert-Equal 0 $r.Code 'exit code'
        Assert-Equal (Join-Path $d 'a.redacted.txt') $r.Json.output_path 'output_path'
        Assert-Equal (X '[\uC774\uB984] [\uC804\uD654]') ([System.IO.File]::ReadAllText($r.Json.output_path)) 'copy'
        $r = Invoke-Redact ('-Path "' + (Join-Path $d '%TEMP%.txt') + '"')
        Assert-Equal '%TEMP%.redacted.txt' $r.Json.output_name 'a real name with percent signs'
    } finally { $script:MoreEnv = @{} }
}

Invoke-Case 'S-7 a name list without a usable name is mentioned' {
    $d = New-Dir
    [System.IO.File]::WriteAllText((Join-Path $d 'a.txt'), 'x', $Utf8)
    foreach ($c in @('', "`r`n  `r`n")) {
        [System.IO.File]::WriteAllText((Join-Path $d 'n.txt'), $c, $Utf8)
        $r = Invoke-Redact ('-Path "' + (Join-Path $d 'a.txt') + '" -NamesFile "' + (Join-Path $d 'n.txt') + '"')
        Assert-Equal 0 $r.Code 'exit code'
        Assert-True (@($r.Json.notes) -ccontains (X '\uC774\uB984 \uBAA9\uB85D \uD30C\uC77C\uC5D0 \uC4F8 \uC218 \uC788\uB294 \uC774\uB984\uC774 \uC5C6\uC2B5\uB2C8\uB2E4. \uD30C\uC77C\uC744 \uC800\uC7A5\uD588\uB294\uC9C0 \uD655\uC778\uD558\uC138\uC694.')) 'note'
    }
}

Invoke-Case 'S-5 a folder in which files can be made but not removed: the reason is kept and the file left behind is named' {
    $d = New-Dir
    $p = Join-Path $d 'a.txt'
    [System.IO.File]::WriteAllText($p, 'call 010-0123-4567')
    $who = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
    $rule = New-Object System.Security.AccessControl.FileSystemAccessRule($who, 'Delete, DeleteSubdirectoriesAndFiles', 'ObjectInherit', 'None', 'Deny')
    $acl = [System.IO.Directory]::GetAccessControl($d)
    $acl.AddAccessRule($rule)
    [System.IO.Directory]::SetAccessControl($d, $acl)
    try { $r = Invoke-Redact ('-Path "' + $p + '"') } finally {
        [void]$acl.RemoveAccessRule($rule)
        [System.IO.Directory]::SetAccessControl($d, $acl)
    }
    Assert-Equal 2 $r.Code 'exit code'
    Assert-True $r.Err.Contains((X '\uC0AC\uBCF8\uC744 \uC800\uC7A5\uD558\uC9C0 \uBABB\uD588\uC2B5\uB2C8\uB2E4')) 'the first reason'
    $left = @(Get-ChildItem -LiteralPath $d -Force | Where-Object { $_.Name -like '~pcg-*.tmp' })
    Assert-Equal 1 $left.Count 'the system refused to remove it'
    Assert-True $r.Err.Contains($left[0].Name) 'the file is named'
    Assert-Equal 1 @($r.Err.Trim().Split([char]10)).Count 'one line'
}

Invoke-Case 'PW-03 marker language follows the language setting' {
    [void](Assert-Copy 'a.txt' $Utf8.GetBytes((X '\uC131\uBA85: \uAE40\uD559\uC0DD 010-0123-4567 student.test{at}example.com')) $Utf8.GetBytes((X '\uC131\uBA85: [NAME] [PHONE] [EMAIL]')) 'en')
}

Invoke-Case 'PW-05 csv: quoted commas, quotes and line ends stay, the number of cells stays' {
    $in = X '\uC774\uB984,\uBA54\uBAA8,"\uC5F0\uB77D\uCC98",\uACC4\uC88C\uBC88\uD638\r\n\uAE40\uD559\uC0DD,"\uCCAB \uC904, ""\uC778\uC6A9""\r\n\uC804\uD654: 010-0123-4568","010-0123-4567",110012345678\r\n"\uC774\uD558\uB298",5" \uBABB,,"x,y"\r\n'
    $want = X '\uC774\uB984,\uBA54\uBAA8,"\uC5F0\uB77D\uCC98",\uACC4\uC88C\uBC88\uD638\r\n[\uC774\uB984],"\uCCAB \uC904, ""\uC778\uC6A9""\r\n\uC804\uD654: [\uC804\uD654]","[\uC804\uD654]",[\uACC4\uC88C\uBC88\uD638]\r\n"[\uC774\uB984]",5" \uBABB,,"x,y"\r\n'
    [void](Assert-Copy 'list.csv' $Utf8.GetBytes($in) $Utf8.GetBytes($want))
    [void](Assert-Copy 'list.tsv' $Utf8.GetBytes((X '\uC774\uB984\t\uBA54\uBAA8\n\uAE40\uD559\uC0DD\ta,b\n')) $Utf8.GetBytes((X '\uC774\uB984\t\uBA54\uBAA8\n[\uC774\uB984]\ta,b\n')))
}

Invoke-Case 'nothing found, empty file: still a verified copy with the same bytes' {
    $j = Assert-Copy 'a.txt' $Utf8.GetBytes("plain words`n") $Utf8.GetBytes("plain words`n")
    Assert-Equal 0 $j.total 'total'
    $j = Assert-Copy 'b.txt' ([byte[]]@()) ([byte[]]@())
    Assert-Equal $true $j.verified 'verified'
}

Invoke-Case 'PW-02 existing copies are not overwritten: -2, -3; relative path, brackets and blanks in the name' {
    $d = New-Dir
    $p = Join-Path $d 'my [list] 1.txt'
    [System.IO.File]::WriteAllText($p, 'a 010-0123-4567')
    [System.IO.File]::WriteAllText((Join-Path $d 'my [list] 1.redacted.txt'), 'old')
    $r = Invoke-Redact '-Path "my [list] 1.txt"' 'ko' $d
    Assert-Equal 0 $r.Code 'exit code'
    Assert-Equal 'my [list] 1.redacted-2.txt' $r.Json.output_name 'second copy'
    $r = Invoke-Redact ('-Path "' + $p + '"')
    Assert-Equal 'my [list] 1.redacted-3.txt' $r.Json.output_name 'third copy'
    Assert-Equal 'old' ([System.IO.File]::ReadAllText((Join-Path $d 'my [list] 1.redacted.txt'))) 'the file that was there is untouched'
    Assert-Equal 4 @(Get-ChildItem -LiteralPath $d -Force).Count 'nothing else in the folder'
}

Invoke-Case 'PN-14 places to check: first note, kinds and lines, no values; none of them with an exact result' {
    $d = New-Dir
    $p = Join-Path $d 'a.txt'
    [System.IO.File]::WriteAllText($p, (X '\uD68C\uC758\n\uC624\uB298 \uB9C8\uD604\uC218 \uACFC\uC7A5\uC774 \uC654\uB2E4.\n\uB0B4\uC5ED 110234567890\n\uC131\uBA85: \uAC15\uD558\uB298'), $Utf8)
    $r = Invoke-Redact ('-Path "' + $p + '"')
    Assert-Equal 0 $r.Code 'exit code'
    Assert-Equal (X '\uC904 2 NAME 1, \uC904 3 NUMBER 1') (@($r.Json.review_spots | ForEach-Object { $_.where + ' ' + $_.kind + ' ' + $_.count }) -join ', ') 'places'
    Assert-Equal 2 $r.Json.review_total 'total'
    Assert-True @($r.Json.notes)[0].StartsWith((X '\uD655\uC778\uD560 \uACF3 2\uAD70\uB370\uAC00 \uC788\uC2B5\uB2C8\uB2E4')) 'first note'
    foreach ($v in @('\uB9C8\uD604\uC218', '110234567890', '\uAC15\uD558\uB298')) { Assert-True (($r.Out + $r.Err).IndexOf((X $v)) -lt 0) 'a value is in the output' }
    $r = Invoke-Redact ('-Path "' + $p + '"') 'en'
    Assert-Equal 'line 2, line 3' (@($r.Json.review_spots | ForEach-Object { $_.where }) -join ', ') 'English places'
}

Invoke-Case 'PN-19 DOC2-08 a name list: missing file, folder, wrong encoding, unread lines, names that never occur' {
    $d = New-Dir
    $p = Join-Path $d 'a.txt'
    $n = Join-Path $d 'n.txt'
    [System.IO.File]::WriteAllText($p, (X '\uAE40\uC601\uD76C \uC5B4\uBA38\uB2C8\uC640 \uD1B5\uD654\uD568. \uD64D\uAE38\uB3D9 \uD559\uC0DD \uACB0\uC11D.'), $Utf8)
    foreach ($q in @((Join-Path $d 'zz.txt'), $d)) {
        $r = Invoke-Redact ('-Path "' + $p + '" -NamesFile "' + $q + '"')
        Assert-Equal 1 $r.Code 'exit code'
        Assert-True $r.Err.Contains((X '\uC774\uB984 \uBAA9\uB85D \uD30C\uC77C\uC774 \uC5C6\uC2B5\uB2C8\uB2E4')) 'the file is missing'
    }
    [System.IO.File]::WriteAllBytes($n, [System.Text.Encoding]::GetEncoding(949).GetBytes((X '\uAE40\uC601\uD76C')))
    $r = Invoke-Redact ('-Path "' + $p + '" -NamesFile "' + $n + '"')
    Assert-Equal 1 $r.Code 'exit code'
    Assert-True ($r.Err.Contains('UTF-8') -and (-not $r.Err.Contains((X '\uC5C6\uC2B5\uB2C8\uB2E4')))) 'the encoding'
    [System.IO.File]::WriteAllText($n, (X '1. \uAE40\uC601\uD76C\n\uD64D\uAE38\uB3D9 \uD559\uC0DD\n12345\n\uD0C1\uC601\uC218\n\uC0AC\uB77C \uC874\uC2A4'), $Utf8)
    $r = Invoke-Redact ('-Path "' + $p + '" -NamesFile "' + $n + '"')
    Assert-Equal (X '[\uC774\uB984] \uC5B4\uBA38\uB2C8\uC640 \uD1B5\uD654\uD568. [\uC774\uB984] \uD559\uC0DD \uACB0\uC11D.') ([System.IO.File]::ReadAllText($r.Json.output_path)) 'copy'
    $notes = @($r.Json.notes) -join "`n"
    Assert-True (-not $notes.Contains((X '\uB450 \uAE00\uC790 \uC774\uB984'))) 'no name of two letters'
    Assert-True ($notes.Contains((X '\uC774\uB984\uC73C\uB85C \uC77D\uC744 \uC218 \uC5C6\uB294 \uC904\uC774 1\uAC1C')) -and $notes.Contains((X '\uC774\uB984 \uBAA9\uB85D \uAC00\uC6B4\uB370 2\uAC1C\uB294 \uBB38\uC11C\uC5D0\uC11C \uD55C \uBC88\uB3C4'))) 'both numbers'
    Assert-True (-not $notes.Contains((X '\uAE00 \uC18D \uC774\uB984\uC740 \uB300\uBD80\uBD84'))) 'no hint when a list was given'
    foreach ($v in @('\uD0C1\uC601\uC218', '\uC874\uC2A4', '\uAE40\uC601\uD76C')) { Assert-True (($r.Out + $r.Err).IndexOf((X $v)) -lt 0) 'a name is in the output' }
}

Invoke-Case 'U-02 PN-22 -NamesFile: names written onto other words, the true number of absent names, the note on two letters' {
    $d = New-Dir
    $p = Join-Path $d 'a.txt'
    $n = Join-Path $d 'n.txt'
    [System.IO.File]::WriteAllText($p, (X '2\uD559\uB144\uCD5C\uC9C0\uC6B0 \uACB0\uC11D, \uB2F4\uB2F9\uD64D\uAE38\uB3D9\n\uD559\uC0DD\uCD5C\uC9C0\uC6B0 \uC9C0\uAC01\n\uD5C8\uC900\uACB0\uC11D'), $Utf8)
    [System.IO.File]::WriteAllText($n, (X '\uCD5C\uC9C0\uC6B0\n\uD64D\uAE38\uB3D9\n\uD5C8\uC900\n\uD0C1\uC601\uC218'), $Utf8)
    $r = Invoke-Redact ('-Path "' + $p + '" -NamesFile "' + $n + '"')
    Assert-Equal (X '2\uD559\uB144[\uC774\uB984] \uACB0\uC11D, \uB2F4\uB2F9[\uC774\uB984]\n\uD559\uC0DD[\uC774\uB984] \uC9C0\uAC01\n[\uC774\uB984]\uACB0\uC11D') ([System.IO.File]::ReadAllText($r.Json.output_path)) 'copy'
    $notes = @($r.Json.notes) -join "`n"
    Assert-True $notes.Contains((X '\uC774\uB984 \uBAA9\uB85D \uAC00\uC6B4\uB370 1\uAC1C\uB294 \uBB38\uC11C\uC5D0\uC11C \uD55C \uBC88\uB3C4')) 'one name is absent'
    Assert-True $notes.Contains((X '\uB450 \uAE00\uC790 \uC774\uB984\uACFC \uAE00\uC790\uAC00 \uAC19\uC740 \uB2E4\uB978 \uB0B1\uB9D0\uB3C4')) 'names of two letters'
}

# ---------------------------------------------------------------- documents as people write them

# name, text, values that must be gone, words that must stay
$Papers = @(
    @('labour.txt', '\uD45C\uC900\uADFC\uB85C\uACC4\uC57D\uC11C\n\n(\uC8FC)\uAC00\uB098\uC0C1\uC0AC(\uC774\uD558 "\uC0AC\uC5C5\uC8FC"\uB77C \uD568)\uACFC(\uC640) \uC784\uB3C4\uD604(\uC774\uD558 "\uADFC\uB85C\uC790"\uB77C \uD568)\uC740 \uB2E4\uC74C\uACFC \uAC19\uC774 \uADFC\uB85C\uACC4\uC57D\uC744 \uCCB4\uACB0\uD55C\uB2E4.\n1. \uADFC\uB85C\uACC4\uC57D\uAE30\uAC04 : 2030\uB144 1\uC6D4 2\uC77C\uBD80\uD130\n2. \uADFC \uBB34 \uC7A5 \uC18C : \uBCF8\uC0AC 3\uCE35\n3. \uC5C5\uBB34\uC758 \uB0B4\uC6A9 : \uCC3D\uACE0 \uC815\uB9AC\n   \uC608\uAE08\uC8FC : \uC784\uB3C4\uD604   \uAD6D\uBBFC 012345-01-012345\n\n(\uC0AC\uC5C5\uC8FC) \uC0AC\uC5C5\uCCB4\uBA85 : \uAC00\uB098\uC0C1\uC0AC   (\uC804\uD654 : 02-0123-4567 )\n        \uC8FC    \uC18C : \uC5C6\uB294\uC2DC \uAC00\uC0C1\uB85C 1\n        \uB300 \uD45C \uC790 : \uCD94\uC131\uD6C8 (\uC11C\uBA85)\n(\uADFC\uB85C\uC790) \uC8FC    \uC18C : \uC5C6\uB294\uC2DC \uAC00\uC0C1\uB85C 22\n        \uC5F0 \uB77D \uCC98 : 010-0111-2222\n        \uC131    \uBA85 : \uC784\uB3C4\uD604 (\uC11C\uBA85)\n',
        @('\uC784\uB3C4\uD604', '\uCD94\uC131\uD6C8', '\uAC00\uC0C1\uB85C', '0111-2222', '0123-4567', '012345-01'), @('\uD45C\uC900\uADFC\uB85C\uACC4\uC57D\uC11C', '\uC0AC\uC5C5\uCCB4\uBA85 : \uAC00\uB098\uC0C1\uC0AC', '\uC5C5\uBB34\uC758 \uB0B4\uC6A9 : \uCC3D\uACE0 \uC815\uB9AC', '\uADFC\uB85C\uACC4\uC57D\uC744 \uCCB4\uACB0\uD55C\uB2E4', '(\uADFC\uB85C\uC790) \uC8FC    \uC18C :')),
    @('counsel.txt', '\uC0C1\uB2F4\uC77C\uC9C0\n\uC0C1\uB2F4\uC77C: 2030-01-15   \uC0C1\uB2F4\uC0AC: \uBB38\uAC00\uC601 \uC784\uC0C1\uC2EC\uB9AC\uC0AC 1\uAE09\n\uB0B4\uB2F4\uC790: \uAC15\uB3C4\uC724 (\uC9112, \uD55C\uBE5B\uC911\uD559\uAD50)\n\uBCF4\uD638\uC790 \uC5F0\uB77D\uCC98: 010-0123-4567 (\uC5B4\uBA38\uB2C8)\n\n\uC0C1\uB2F4\uC0AC: \uC694\uC998 \uC5B4\uB5A0\uC138\uC694?\n\uB0B4\uB2F4\uC790: \uC6B0\uC6B8\uD574\uC11C\n\uC0C1\uB2F4\uC0AC: \uC7A0\uC740 \uC798 \uC790\uB098\uC694\n\uB0B4\uB2F4\uC790: \uD55C\uC228\n\uC0C1\uB2F4\uC0AC: \uADF8\uB807\uAD70\uC694\n\uB0B4\uB2F4\uC790: \uBC30\uACE0\uD30C\uC694\n\n\uC885\uD569 \uC758\uACAC: \uAC15\uB3C4\uC724 \uD559\uC0DD\uC740 \uD55C\uC228\uC744 \uC790\uC8FC \uC270\uB2E4. \uB2E4\uC74C \uC0C1\uB2F4\uC740 \uBB38\uAC00\uC601 \uC120\uC0DD\uB2D8\uC774 \uC9C4\uD589.\n\uC791\uC131\uC790 \uBB38\uAC00\uC601 (\uC778)\n',
        @('\uBB38\uAC00\uC601', '\uAC15\uB3C4\uC724', '0123-4567'), @('\uC0C1\uB2F4\uC77C\uC9C0', '\uC6B0\uC6B8\uD574\uC11C', '\uD55C\uC228\uC744 \uC790\uC8FC \uC270\uB2E4', '\uC885\uD569 \uC758\uACAC', '\uC120\uC0DD\uB2D8\uC774 \uC9C4\uD589', '\uC784\uC0C1\uC2EC\uB9AC\uC0AC 1\uAE09')),
    @('minutes.md', '# \uD68C\uC758\uB85D\n\n- \uC77C\uC2DC: 2030-01-15 10:00\n- \uCC38\uC11D: \uC11C\uC900\uD638 \uCC45\uC784\uC5F0\uAD6C\uC6D0, \uC548\uC18C\uB77C \uD30C\uD2B8\uC7A5, \uB178\uC720\uC9C4(\uB514\uC790\uC778)\n- \uBD88\uCC38: \uC624\uD0DC\uC591 \uD504\uB85C\n- \uC791\uC131\uC790: \uD568\uBBFC\uC9C0\n\n| \uC5C5\uBB34 | \uB2F4\uB2F9 | \uAE30\uD55C | \uC6B0\uC120\uC21C\uC704 |\n|---|---|---|---|\n| \uC11C\uBC84 \uC774\uC804 | \uC11C\uC900\uD638 | 12/20 | \uC0C1 |\n| \uD654\uBA74 \uC218\uC815 | \uC548\uC18C\uB77C | 12/24 | \uC911 |\n| \uC18C\uACC4 | 2\uAC74 | | |\n| \uBB38\uC11C \uC815\uB9AC | \uB178\uC720\uC9C4 | 12/27 | \uD558 |\n\n\uAE30\uD55C \uB0B4\uC5D0 \uB05D\uB0B4\uACE0, \uC9C4\uCC99 \uC0C1\uD669\uC740 \uD568\uBBFC\uC9C0 \uB9E4\uB2C8\uC800\uC5D0\uAC8C \uC54C\uB9B0\uB2E4. \uC6B0\uC120\uC21C\uC704\uB294 \uB2E4\uC2DC \uC815\uD55C\uB2E4.\n',
        @('\uC11C\uC900\uD638', '\uC548\uC18C\uB77C', '\uB178\uC720\uC9C4', '\uC624\uD0DC\uC591', '\uD568\uBBFC\uC9C0'), @('| \uC5C5\uBB34 | \uB2F4\uB2F9 | \uAE30\uD55C | \uC6B0\uC120\uC21C\uC704 |', '\uC11C\uBC84 \uC774\uC804', '\uD654\uBA74 \uC218\uC815', '\uAE30\uD55C \uB0B4\uC5D0 \uB05D\uB0B4\uACE0', '\uC6B0\uC120\uC21C\uC704\uB294 \uB2E4\uC2DC', '\uCC45\uC784\uC5F0\uAD6C\uC6D0', '\uC9C4\uCC99 \uC0C1\uD669\uC740')),
    @('delivery.csv', '\uBC88\uD638,\uBC1B\uC73C\uC2DC\uB294 \uBD84 \uC131\uD568,\uC5F0\uB77D\uCC98,\uBC30\uC1A1\uC9C0,\uBC30\uC1A1\uBA54\uBAA8,\uC1A1\uC7A5\uBC88\uD638\n1,\uD64D\uAE38\uB3D9,1001234567,"\uC5C6\uB294\uC2DC \uAC00\uC9DC\uB85C 12, 3\uB3D9",\uBB38 \uC55E,123456789012\n2,\uC751\uC6B0\uC60C \uD2F0 \uD750\uC5C9,\uD655\uC778,\uC5C6\uB294\uC2DC \uAC00\uC9DC\uB85C 13,\uACBD\uBE44\uC2E4,123456789013\n,\uC18C\uACC4,2\uAC74,,,\n3,\uAE40\uC601\uD76C,1001234569,\uC5C6\uB294\uC2DC \uAC00\uC9DC\uB85C 14,\uC751\uC6B0\uC60C \uD2F0 \uD750\uC5C9 \uB300\uC2E0 \uBC1B\uC74C,123456789014\n\n\uC548\uB0B4 \uC0AC\uD56D\n\uBC30\uC1A1 \uBB38\uC758\uB294 \uACE0\uAC1D\uC13C\uD130\uB85C \uD574 \uC8FC\uC138\uC694.\n',
        @('\uD64D\uAE38\uB3D9', '\uC751\uC6B0\uC60C', '\uD750\uC5C9', '\uAE40\uC601\uD76C', '1001234567', '1001234569', '\uAC00\uC9DC\uB85C'), @('\uBC88\uD638,\uBC1B\uC73C\uC2DC\uB294 \uBD84 \uC131\uD568,\uC5F0\uB77D\uCC98,\uBC30\uC1A1\uC9C0,\uBC30\uC1A1\uBA54\uBAA8,\uC1A1\uC7A5\uBC88\uD638', '\uBB38 \uC55E', '\uACBD\uBE44\uC2E4', '123456789013', '\uBC30\uC1A1 \uBB38\uC758\uB294 \uACE0\uAC1D\uC13C\uD130\uB85C', '\uB300\uC2E0 \uBC1B\uC74C')),
    @('refund.txt', '\uD658\uBD88 \uC811\uC218\n\uACE0\uAC1D\uB2D8 \uC131\uD568 : \uB958\uD558\uB9B0\uB2D8\n\uBCF4\uB0B4\uC2DC\uB294 \uBD84 : \uB178\uC720\uC9C4 / \uBC1B\uC73C\uC2DC\uB294 \uBD84 : \uC624\uD0DC\uC591\n\uC608\uAE08\uC8FC: \uC548\uC18C\uB77C, \uC2E0\uD55C 110-012-345678\n\uD658\uBD88\uACC4\uC88C(\uAE30\uC5C5\uC740\uD589 012-345678-01-234, \uC608\uAE08\uC8FC: \uD558\uC608\uB9B0)\uB85C \uC9C0\uAE09\uD55C\uB2E4.\n\uAC11\uC758 \uB2F4\uB2F9\uC790 : \uD568\uBBFC\uC9C0 \uB300\uB9AC\n\uC2E0\uD55C \uACE0\uAC1D\uC740 \uC218\uC218\uB8CC \uBA74\uC81C, \uAD6D\uBBFC\uC740\uD589\uC740 \uBCC4\uB3C4. \uB958\uD558\uB9B0 \uACE0\uAC1D \uD655\uC778 \uC644\uB8CC.\n',
        @('\uB958\uD558\uB9B0', '\uB178\uC720\uC9C4', '\uC624\uD0DC\uC591', '\uC548\uC18C\uB77C', '\uD558\uC608\uB9B0', '\uD568\uBBFC\uC9C0', '110-012', '012-345678'), @('\uD658\uBD88 \uC811\uC218', '\uB85C \uC9C0\uAE09\uD55C\uB2E4', '\uC2E0\uD55C \uACE0\uAC1D\uC740 \uC218\uC218\uB8CC \uBA74\uC81C, \uAD6D\uBBFC\uC740\uD589\uC740 \uBCC4\uB3C4', '\uACE0\uAC1D \uD655\uC778 \uC644\uB8CC')),
    @('ticket.txt', 'IT \uD5EC\uD504\uB370\uC2A4\uD06C \uD2F0\uCF13 HD-88214\n\uC811\uC218 \uCC44\uB110: \uC804\uD654 \u2192 \uCC44\uD305 \uC804\uD658\n\uC694\uCCAD\uC790: \uC7AC\uBB34\uD300 \uD3B8\uC218\uBBFC \uB300\uB9AC\n\uB2F4\uB2F9\uC790: \uB0A8\uB3C4\uC77C\n\n[\uB300\uD654 \uAE30\uB85D]\n09:12 \uD3B8\uC218\uBBFC: \uC548\uB155\uD558\uC138\uC694, \uBC95\uC778\uCE74\uB4DC \uC815\uC0B0 \uD654\uBA74\uC774 \uC548 \uC5F4\uB824\uC694.\n09:13 \uB0A8\uB3C4\uC77C: \uC811\uC18D\uD558\uC2E0 PC IP\uAC00 192.0.2.57 \uB9DE\uB098\uC694? \uD504\uB85C\uADF8\uB7A8 \uBC84\uC804\uB3C4 \uC54C\uB824\uC8FC\uC138\uC694.\n09:15 \uD3B8\uC218\uBBFC: \uBC84\uC804\uC740 4.11.0.2301 \uC774\uACE0\uC694, \uCE74\uB4DC\uBC88\uD638 4111 1111 1111 1111 \uC870\uD68C\uD558\uBA74 \uBA48\uCDB0\uC694. \uC606\uC790\uB9AC \uAE08\uB098\uB798 \uC528 \uAC83 5105105105105100 \uC740 \uC798 \uB429\uB2C8\uB2E4.\n09:21 \uB0A8\uB3C4\uC77C: \uC6D0\uACA9 \uC811\uC18D\uD558\uACA0\uC2B5\uB2C8\uB2E4. \uD300\uC7A5\uB2D8 \uAD6D\uC2B9\uD604 \uB2D8 \uC2B9\uC778\uC774 \uD544\uC694\uD574\uC694.\n09:30 \uD3B8\uC218\uBBFC: \uC2B9\uC778 \uBA54\uC77C \uBCF4\uB0C8\uB300\uC694. \uC81C \uBA54\uC77C\uC740 soomin.pyeon{at}example.com \uC785\uB2C8\uB2E4.\n09:48 \uB0A8\uB3C4\uC77C: \uD574\uACB0\uB410\uC2B5\uB2C8\uB2E4. \uCE90\uC2DC \uC0AD\uC81C \uD6C4 \uC815\uC0C1.\n\n[\uCD94\uAC00 \uC694\uCCAD]\n\uD3B8\uC218\uBBFC\uB2D8\uC774 \uD1F4\uADFC \uD6C4 \uC5F0\uB77D\uCC98\uB85C 010-0246-8135 \uB97C \uB0A8\uAE40. \uAC1C\uC778 \uBA54\uC77C sumin0412{at}example.net.\n\uAE08\uB098\uB798 \uC0AC\uC6D0 PC\uB3C4 \uAC19\uC740 \uC99D\uC0C1 \uAC00\uB2A5\uC131 \uC788\uC5B4 \uB0B4\uC77C 14\uC2DC \uC810\uAC80. \uC7A5\uBE44 \uC790\uC0B0\uBC88\uD638 AS-2031-000447.\n\uAD00\uB828 \uAC70\uB798\uCC98 \uC1A1\uAE08 \uD14C\uC2A4\uD2B8\uB294 \uAE30\uC5C5\uC740\uD589 013-000000-01-019 \uC5D0 1\uC6D0 \uBCF4\uB0C4.',
        @('\uB0A8\uB3C4\uC77C', '4111 1111', '5105105105105100', '0246-8135', 'soomin', 'sumin0412', '013-000000'), @('\uC811\uC218 \uCC44\uB110: \uC804\uD654', '\uBC84\uC804\uC740 4.11.0.2301 \uC774\uACE0\uC694', '\uC870\uD68C\uD558\uBA74 \uBA48\uCDB0\uC694', '\uCE90\uC2DC \uC0AD\uC81C \uD6C4 \uC815\uC0C1', '\uC7A5\uBE44 \uC790\uC0B0\uBC88\uD638 AS-2031-000447', '\uC5D0 1\uC6D0 \uBCF4\uB0C4')),
    @('mail.txt', '\uBCF4\uB0B8\uC0AC\uB78C: \uC11C\uC900\uD638 <seo.test{at}example.com>\n\uBC1B\uB294\uC0AC\uB78C: \uC548\uC18C\uB77C <an.test{at}example.com>\n\uC81C\uBAA9: \uACAC\uC801 \uBB38\uC758\n\n\uC548\uC18C\uB77C\uB2D8 \uC548\uB155\uD558\uC138\uC694. \uACAC\uC801\uC11C\uB97C \uBCF4\uB0B4 \uB4DC\uB9BD\uB2C8\uB2E4.\n\uC11C\uC900\uD638 \uB4DC\uB9BC\n',
        @('\uC11C\uC900\uD638', '\uC548\uC18C\uB77C', 'example.com'), @('\uC81C\uBAA9: \uACAC\uC801 \uBB38\uC758', '\uACAC\uC801\uC11C\uB97C \uBCF4\uB0B4 \uB4DC\uB9BD\uB2C8\uB2E4', '\uB4DC\uB9BC'))
)
foreach ($c in $Papers) {
    $c2 = $c
    Invoke-Case ('paper: ' + $c2[0] + ' - no value left, the rest stays') {
        $d = New-Dir
        $p = Join-Path $d $c2[0]
        [System.IO.File]::WriteAllText($p, (X $c2[1]), $Utf8)
        $r = Invoke-Redact ('-Path "' + $p + '"')
        Assert-Equal 0 $r.Code 'exit code'
        $out = [System.IO.File]::ReadAllText($r.Json.output_path)
        for ($i = 0; $i -lt $c2[2].Count; $i++) { Assert-True ($out.IndexOf((X $c2[2][$i])) -lt 0) ('value ' + $i + ' is still there') }
        for ($i = 0; $i -lt $c2[3].Count; $i++) { Assert-True ($out.IndexOf((X $c2[3][$i])) -ge 0) ('text ' + $i + ' is gone') }
    }
}

Invoke-Case 'PN-03 -NamesFile: names are masked, the list appears nowhere' {
    $d = New-Dir
    $p = Join-Path $d 'a.txt'
    [System.IO.File]::WriteAllText($p, (X '\uBC15\uBC14\uB2E4\uAC00 \uC654\uB2E4'), $Utf8)
    $n = Join-Path $d 'names.txt'
    [System.IO.File]::WriteAllText($n, (X '\uBC15\uBC14\uB2E4\n\uC5C6\uB294\uC774\uB984\n\uC194\n'), $Utf8)
    $r = Invoke-Redact ('-Path "' + $p + '" -NamesFile "' + $n + '"')
    Assert-Equal 0 $r.Code 'exit code'
    Assert-Equal (X '[\uC774\uB984]\uAC00 \uC654\uB2E4') ([System.IO.File]::ReadAllText($r.Json.output_path)) 'copy'
    foreach ($w in @('\uBC15\uBC14\uB2E4', '\uC5C6\uB294\uC774\uB984')) { Assert-True (-not ($r.Out + $r.Err).Contains((X $w))) 'a name of the list is in the output' }
    Assert-Equal 3 @($r.Json.notes).Count 'notes about the one-letter name, names that never occur, the file name'
    [System.IO.File]::WriteAllText($n, ("ab`n" * 5001), $Utf8)
    $r = Invoke-Redact ('-Path "' + $p + '" -NamesFile "' + $n + '"')
    Assert-Equal 1 $r.Code 'list too long'
    Assert-Equal 3 @(Get-ChildItem -LiteralPath $d -Force).Count 'no second copy'
}

Invoke-Case 'PW-01 refusals: exit 1, one line on stderr, nothing on stdout, no file, no event row' {
    $d = New-Dir
    $plain = $Utf8.GetBytes('010-0123-4567')
    foreach ($n in @('a.xls', 'a.doc', 'a.xlsm', 'a.docm', 'a.hwp', 'a.hwpx', 'a.pdf', 'a.exe', 'noext')) { [System.IO.File]::WriteAllBytes((Join-Path $d $n), $plain) }
    [System.IO.File]::WriteAllBytes((Join-Path $d 'binary.txt'), [byte[]]@(1, 0, 2, 0, 0, 0xD8, 9))
    [System.IO.File]::WriteAllBytes((Join-Path $d 'badbytes.txt'), [byte[]]@(0x61, 0xFF, 0xFF, 0x62, 0x81))
    $big = New-Object System.IO.FileStream((Join-Path $d 'big.txt'), [System.IO.FileMode]::Create)
    $big.SetLength(50MB + 1); $big.Dispose()
    $before = Get-Names $d
    $rows = (Get-Events).Count
    $calls = @('', '-Path ""', ('-Path "' + $d + '"'), ('-Path "' + (Join-Path $d 'missing.txt') + '"'), ('-Path "' + (Join-Path $d 'a.xls') + '" extra'))
    # PW-13: NUL bytes in a text, an even and an odd number of them
    [System.IO.File]::WriteAllBytes((Join-Path $d 'nul1.txt'), [byte[]]($Utf8.GetBytes('call 010-0123-4567 now') + @(0, 0)))
    [System.IO.File]::WriteAllBytes((Join-Path $d 'nul2.txt'), [byte[]]($Utf8.GetBytes('name: x 010-0123-4567') + @(0) + $Utf8.GetBytes(' more') + @(0)))
    [System.IO.File]::WriteAllBytes((Join-Path $d 'nul3.csv'), [byte[]]([System.Text.Encoding]::GetEncoding(949).GetBytes((X '\uC774\uB984,\uC804\uD654\n\uAE40\uD558\uB298,010-0123-4567')) + @(0)))
    $before = Get-Names $d
    foreach ($n in $before.Split('|')) { $calls += ('-Path "' + (Join-Path $d $n) + '"') }
    $i = 0
    foreach ($c in $calls) {
        $i++
        $r = Invoke-Redact $c
        Assert-Equal 1 $r.Code ('exit code of call ' + $i)
        Assert-Equal 0 $r.Out.Length ('stdout of call ' + $i)
        Assert-Equal 1 @($r.Err.Trim().Split([char]10)).Count ('stderr lines of call ' + $i)
        Assert-True ($r.Err.Trim().Length -gt 10) ('stderr has a sentence, call ' + $i)
    }
    Assert-Equal $before (Get-Names $d) 'no file was added'
    Assert-Equal $rows (Get-Events).Count 'no event row'
}

Invoke-Case 'text over 10 million characters is refused, not cut, and within seconds' {
    # 10000001 characters each; the second one is full of fields and commas, the third is no UTF-8
    $ko = X '\uC131\uBA85,\uC804\uD654,\uC8FC\uC18C,\n'
    $texts = @(@('long.txt', (("word word word word`n" * 500000) + 'x'), $Utf8), @('long.csv', (($ko * 1000000) + 'x'), $Utf8), @('long.md', (($ko * 1000000) + 'x'), [System.Text.Encoding]::GetEncoding(949)))
    foreach ($t in $texts) {
        $d = New-Dir
        $p = Join-Path $d $t[0]
        Assert-Equal 10000001 $t[1].Length 'length of the sample'
        [System.IO.File]::WriteAllText($p, $t[1], $t[2])
        $w = [System.Diagnostics.Stopwatch]::StartNew()
        $r = Invoke-Redact ('-Path "' + $p + '"')
        $sec = $w.Elapsed.TotalSeconds
        Write-Host ('METRIC too_long ' + $t[0] + ' seconds=' + [Math]::Round($sec, 1))
        Assert-Equal 1 $r.Code 'exit code'
        Assert-Equal $t[0] (Get-Names $d) 'no copy, no temporary file'
        Assert-True ($sec -le 15) 'the refusal takes too long'
    }
}

Invoke-Case 'PW-04 a copy that fails the re-check, an original that changes, and an internal error: exit 2, no file left, no value' {
    # A scratch copy of the engine in which one function is replaced: the real one cannot be made to fail from outside.
    $box = Join-Path $Work 'box'
    New-Item -ItemType Directory -Force -Path $box | Out-Null
    foreach ($n in @('engine\common', 'engine\redact', 'rules', '.claude-plugin')) {
        New-Item -ItemType Directory -Force -Path (Split-Path -Parent (Join-Path $box $n)) | Out-Null
        Copy-Item -LiteralPath (Join-Path $Root $n) -Destination (Join-Path $box $n) -Recurse
    }
    $source = [System.IO.File]::ReadAllText($Script)
    $breaks = @(
        @('$left = Test-RedactCopy $state $back $Ext', '$left = 1'),
        @('$left = Find-PcgRedactLeft $state $back $Ext', '$left = 1'),
        @('$left = Test-RedactCopy $state $back $Ext', '$left = 0; [System.IO.File]::AppendAllText($File, "x")'),
        @('$left = Test-RedactCopy $state $back $Ext', 'throw (New-Object System.Text.RegularExpressions.RegexMatchTimeoutException("010-0123-4567", "x", [TimeSpan]::FromSeconds(1)))'),
        @('$left = Test-RedactCopy $state $back $Ext', 'throw ("boom " + [System.Text.Encoding]::UTF8.GetString($original))')
    )
    $old = $Script
    try {
        foreach ($b in $breaks) {
            Assert-True $source.Contains($b[0]) 'the line to break is there'
            $script:Script = Join-Path $box 'engine\redact.ps1'
            [System.IO.File]::WriteAllText($Script, $source.Replace($b[0], $b[1]))
            $d = New-Dir
            $p = Join-Path $d 'a.txt'
            [System.IO.File]::WriteAllText($p, 'call 010-0123-4567')
            $rows = (Get-Events).Count
            $r = Invoke-Redact ('-Path "' + $p + '"')
            Assert-Equal 2 $r.Code 'exit code'
            if ($b[1].Contains('Timeout')) { Assert-True ($r.Err.Contains((X '\uB098\uB220\uC11C')) ) 'DOC-07 a search out of time says what to do' }
            Assert-Equal 'a.txt' (Get-Names $d) 'no copy and no temporary file'
            Assert-Equal $false $r.Json.verified 'verified'
            Assert-Equal $true ($null -eq $r.Json.output_path) 'output_path is null'
            Assert-True (-not ($r.Out + $r.Err).Contains('0123')) 'a value is in the output'
            $ev = Get-Events
            Assert-Equal ($rows + 1) $ev.Count 'one event row'
            Assert-Equal 0 $ev[$ev.Count - 1].count 'count 0'
        }
    } finally { $script:Script = $old }
}

Invoke-Case 'values never reach stdout, stderr or the state folder (all cases above)' {
    $all = ''
    foreach ($f in (Get-ChildItem -LiteralPath $HomeDir -Recurse -File)) { $all += [System.IO.File]::ReadAllText($f.FullName) }
    foreach ($w in @('0123-4567', '3234564', 'student.test', '4111-1111', '\uAE40\uD559\uC0DD', 'memo', 'list')) { Assert-True (-not $all.Contains((X $w))) 'a value or file name is in the state folder' }
}

Invoke-Case 'redact.ps1 and engine\redact start nothing, load no program code and use no network' {
    $files = @(Get-Item -LiteralPath $Script) + @(Get-ChildItem -LiteralPath (Join-Path $Root 'engine\redact') -Filter '*.ps1')
    $bad = 'Start-Process|Invoke-Item|Invoke-Expression|\biex\b|Diagnostics\.Process\b|ComObject|TypeDefinition|ExtractTo|Expand-Archive|WebRequest|WebClient|HttpClient|Net\.Sockets|RestMethod|XmlUrlResolver'
    foreach ($f in $files) {
        $src = [System.IO.File]::ReadAllText($f.FullName)
        Assert-True (-not [regex]::IsMatch($src, $bad, 'IgnoreCase')) ($f.Name + ' has a forbidden call')
        Assert-True (-not [regex]::IsMatch($src, '[^\x00-\x7F]')) ($f.Name + ' is not pure ASCII')
    }
}

if ($OwnTmp) { [System.IO.Directory]::Delete($TmpBase, $true) }
Complete-Tests
