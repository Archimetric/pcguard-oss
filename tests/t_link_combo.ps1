# t_link_combo.ps1 - brand label plus extra words in the registrable label:
# look-alike token (L-IDN-03) and literal brand token (L-CMB-01).
#
# Positive inputs use reserved .example / .test hosts only and are built in
# code. Real brand domains appear only as must-stay-safe inputs. Case names
# never contain URLs. Pure ASCII.

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'lib\testlib.ps1')

$Root = Split-Path -Parent $PSScriptRoot
$LinkPs1 = Join-Path (Join-Path (Join-Path $Root 'engine') 'link') 'link.ps1'

# Never let a direct run write into the real user home.
if ([string]::IsNullOrEmpty($env:PCGUARD_HOME)) {
    $tmpBase = $env:PCGUARD_TEST_TMP
    if ([string]::IsNullOrEmpty($tmpBase)) {
        $tmpBase = Join-Path $env:TEMP ('pcguard-test-' + (Get-Date).ToString('yyyyMMdd-HHmmss') + '-' + [Guid]::NewGuid().ToString('N').Substring(0, 6))
    }
    $env:PCGUARD_HOME = Join-Path (Join-Path $tmpBase 'link-combo') 'home'
    New-Item -ItemType Directory -Force -Path $env:PCGUARD_HOME | Out-Null
}

. $LinkPs1

$S = 'https' + '://'

function Get-Verdict {
    param([string]$Url)
    $v = Invoke-PcgLinkCheck -Url $Url
    if ($v -is [System.Array]) { $v = $v[$v.Count - 1] }
    return $v
}

function Get-RuleIds {
    param($Verdict)
    $ids = @()
    foreach ($f in @($Verdict.findings)) { $ids += [string]$f.rule_id }
    return , $ids
}

function Get-FindingOf {
    param($Verdict, [string]$RuleId)
    foreach ($f in @($Verdict.findings)) { if ([string]$f.rule_id -ceq $RuleId) { return $f } }
    return $null
}

function Assert-Fires {
    param([string]$Url, [string]$RuleId, [string]$Severity, [string]$Verdict, [string]$BrandName)
    $v = Get-Verdict $Url
    $ids = Get-RuleIds $v
    Assert-True ($ids -ccontains $RuleId) ('rule fires, got: ' + ($ids -join ','))
    $f = Get-FindingOf $v $RuleId
    Assert-Equal $Severity ([string]$f.severity) 'severity'
    Assert-Equal $Verdict ([string]$v.verdict) 'verdict'
    $ev = [string]$f.evidence
    Assert-True ($ev.Length -le 200) 'evidence at most 200 chars'
    Assert-True ($ev.Contains($BrandName)) 'evidence names the brand'
    Assert-True ($ev.Contains('[.]')) 'evidence domain is defanged'
}

function Assert-StaysSafe {
    param([string]$Url)
    $v = Get-Verdict $Url
    $ids = Get-RuleIds $v
    Assert-True (-not ($ids -ccontains 'L-IDN-03')) ('no look-alike finding, got: ' + ($ids -join ','))
    Assert-True (-not ($ids -ccontains 'L-CMB-01')) ('no combo finding, got: ' + ($ids -join ','))
    Assert-Equal 'safe' ([string]$v.verdict) ('verdict, findings: ' + ($ids -join ','))
}

# --- positives: look-alike brand token plus extra words (L-IDN-03) ---

Invoke-Case 'digit one for l plus a hyphenated extra word is a look-alike' {
    Assert-Fires ($S + 'paypa1-secure.example/login') 'L-IDN-03' 'danger' 'danger' 'PayPal'
}

Invoke-Case 'digit zeros for o plus a hyphenated extra word is a look-alike' {
    Assert-Fires ($S + 'g00gle-login.test') 'L-IDN-03' 'danger' 'danger' 'Google'
}

Invoke-Case 'digit one for l glued to an extra word without hyphen is a look-alike' {
    Assert-Fires ($S + 'paypa1secure.example') 'L-IDN-03' 'danger' 'danger' 'PayPal'
}

Invoke-Case 'look-alike token does not also fire combosquatting' {
    $v = Get-Verdict ($S + 'paypa1-secure.example/login')
    $ids = Get-RuleIds $v
    Assert-True (-not ($ids -ccontains 'L-CMB-01')) ('no combo finding, got: ' + ($ids -join ','))
}

# --- positives: literal brand token plus extra words (L-CMB-01) ---

Invoke-Case 'literal brand token with a trailing extra word is combosquatting' {
    Assert-Fires ($S + 'naver-kr.test') 'L-CMB-01' 'caution' 'caution' 'Naver'
}

Invoke-Case 'literal brand token with a leading extra word is combosquatting' {
    Assert-Fires ($S + 'secure-kakao.test') 'L-CMB-01' 'caution' 'caution' 'Kakao'
}

# --- negatives: must stay safe ---

Invoke-Case 'university domain stays safe' { Assert-StaysSafe ($S + 'example.ac.kr/') }
Invoke-Case 'official code hosting domain stays safe' { Assert-StaysSafe ($S + 'github.com/') }
Invoke-Case 'official subdomain of a brand stays safe' { Assert-StaysSafe ($S + 'docs.google.com/') }
Invoke-Case 'official portal with www stays safe' { Assert-StaysSafe ($S + 'www.naver.com/') }
Invoke-Case 'brand as plain substring of a longer word stays safe (apple)' { Assert-StaysSafe ($S + 'pineapple.example/') }
Invoke-Case 'brand as plain substring of a longer word stays safe (toss)' { Assert-StaysSafe ($S + 'tossup.example/') }
Invoke-Case 'reserved example domain stays safe' { Assert-StaysSafe ($S + 'www.example.com/') }
Invoke-Case 'label literally equal to a brand label stays safe (approved)' { Assert-StaysSafe ($S + 'paypal.test/') }

Complete-Tests
