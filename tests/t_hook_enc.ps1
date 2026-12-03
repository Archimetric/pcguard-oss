. "$PSScriptRoot\lib\testlib.ps1"
. "$PSScriptRoot\samples\hook\hookharness.ps1"

# t_hook_enc.ps1 - T-H-ENC / N3: UTF-8 bytes in, UTF-8 bytes out, Korean paths survive unchanged,
# a Korean word glued to an email does not break decoding. T-H-LOG at the end.

$emailLike = 'student.test@example.com'
$koFolder = Get-KoText 'folder'
$koContact = Get-KoText 'contact'

function Find-Bytes {
    param([byte[]]$Haystack, [byte[]]$Needle)
    if ($Needle.Length -eq 0) { return $true }
    for ($i = 0; $i -le ($Haystack.Length - $Needle.Length); $i++) {
        $ok = $true
        for ($j = 0; $j -lt $Needle.Length; $j++) {
            if ($Haystack[$i + $j] -ne $Needle[$j]) { $ok = $false; break }
        }
        if ($ok) { return $true }
    }
    return $false
}

function Invoke-Hook {
    param([string]$Command, [string]$Cwd, [string]$HomeDir = '')
    if ([string]::IsNullOrEmpty($HomeDir)) { $HomeDir = New-TestHome }
    $r = Invoke-Guard -InputText (New-HookJson -Command $Command -Cwd $Cwd) -HomeDir $HomeDir
    $r['Home'] = $HomeDir
    return $r
}

# repository whose own folder name is Korean, with a Korean sub folder that holds the staged .env
$koRepo = New-TestRepo $koFolder @{ ($koFolder + '/.env') = 'x'; 'README.md' = 'hello' } -Stage

Invoke-Case 'T-H-ENC: staged .env in a Korean folder -> deny; Korean path comes back unchanged after UTF-8 decode' {
    $cmd = 'git commit -m "' + $koContact + $emailLike + '"'
    $r = Invoke-Hook $cmd $koRepo
    Assert-Equal 0 $r.Code 'exit code'
    Assert-Equal 'deny' (Get-Decision $r) 'decision'
    Assert-True ($null -ne $r.Json) 'stdout parsed as JSON after UTF-8 decode'
    $reason = Get-Reason $r
    Assert-True ($reason.Contains($koFolder + '/.env')) 'Korean path appears in the reason exactly as written'
    Assert-True (-not $r.Stdout.Contains([string][char]0xFFFD)) 'no replacement characters in stdout'
    Assert-True (-not $reason.Contains([string][char]0xFFFD)) 'no replacement characters in the reason'
    Assert-Equal '' $r.Stderr.Trim() 'stderr is empty'
}

Invoke-Case 'T-H-ENC: stdout bytes are UTF-8 without BOM and contain the Korean path as UTF-8 bytes' {
    $r = Invoke-Hook ('git commit -m x') $koRepo
    Assert-Equal 'deny' (Get-Decision $r) 'decision'
    Assert-True ($r.Bytes.Length -gt 3) 'stdout has bytes'
    Assert-True (-not (($r.Bytes[0] -eq 0xEF) -and ($r.Bytes[1] -eq 0xBB) -and ($r.Bytes[2] -eq 0xBF))) 'no BOM'
    Assert-Equal ([int][char]'{') ([int]$r.Bytes[0]) 'first byte is an opening brace'
    $needle = $script:Utf8NoBom.GetBytes($koFolder + '/.env')
    Assert-True (Find-Bytes $r.Bytes $needle) 'raw stdout contains the UTF-8 bytes of the Korean path'
    $koReason = $script:Utf8NoBom.GetBytes((Get-Reason $r))
    Assert-True ($koReason.Length -gt 0) 'reason re-encodes'
}

Invoke-Case 'T-H-ENC: Korean word directly in front of an email in a non-git command decodes and passes' {
    $r = Invoke-Hook ('echo ' + $koContact + $emailLike) $koRepo
    Assert-Equal 0 $r.Code 'exit code'
    Assert-True ($null -eq (Get-Decision $r)) 'no decision'
    Assert-Equal '' $r.Stderr.Trim() 'stderr is empty'
    Assert-Equal 0 @(Read-Events $r.Home).Count 'no rows'
}

Invoke-Case 'T-H-ENC: git add -A in a Korean folder with an untracked Korean-named secret file -> Korean name in the reason' {
    $secret = New-FakeSecret 'github_token'
    $repo = New-TestRepo ('add-' + $koFolder) @{ ($koFolder + '/' + $koContact + '.txt') = ("t=" + $secret + "`n") }
    $r = Invoke-Hook 'git add -A' $repo
    Assert-Equal 'deny' (Get-Decision $r) 'decision'
    Assert-True ((Get-Reason $r).Contains($koFolder + '/' + $koContact + '.txt')) 'Korean file name unchanged'
    Assert-True ((Get-Reason $r).Contains('github_token')) 'pattern name'
    Assert-True (-not $r.Stdout.Contains('A1b2A1b2')) 'value not printed'
}

Invoke-Case 'T-H-ENC: Korean message text from messages.json is intact in the reason' {
    $r = Invoke-Hook 'git commit -m x' $koRepo
    $reason = Get-Reason $r
    $word = -join ([char]0xADDC, [char]0xCE59)
    Assert-True ($reason.Contains($word)) 'Korean word from the message file is present'
}

Invoke-Case 'T-H-ENC: Korean cwd with git -C and a relative Korean path' {
    $elsewhere = New-TestFolder 'elsewhere'
    $r = Invoke-Hook ('git -C "' + $koRepo + '" commit -m x') $elsewhere
    Assert-Equal 'deny' (Get-Decision $r) 'decision'
    Assert-True ((Get-Reason $r).Contains($koFolder + '/.env')) 'Korean path'
}

Invoke-Case 'T-H-ENC: invalid UTF-8 byte in the input does not crash the guard' {
    $prefix = $script:Utf8NoBom.GetBytes('{"session_id":"s","cwd":"x","tool_name":"Bash","tool_input":{"command":"echo ')
    $suffix = $script:Utf8NoBom.GetBytes('"}}')
    $all = New-Object byte[] ($prefix.Length + 1 + $suffix.Length)
    [Array]::Copy($prefix, 0, $all, 0, $prefix.Length)
    $all[$prefix.Length] = 0xFF
    [Array]::Copy($suffix, 0, $all, $prefix.Length + 1, $suffix.Length)
    $h = New-TestHome
    $r = Invoke-Guard -InputBytes $all -InputText '' -HomeDir $h
    Assert-Equal 0 $r.Code 'exit code'
    Assert-True ($null -eq (Get-Decision $r)) 'no decision'
}

Invoke-Case 'T-H-LOG: events.jsonl holds only 12.5 fields and no Korean names, paths, emails, URLs, secret pieces' {
    $rows = Assert-EventsClean @($emailLike, $koFolder, $koContact, '.env', 'README', 'A1b2', 'elsewhere')
    Assert-True ($rows -ge 3) 'rows were checked'
}

Complete-Tests
