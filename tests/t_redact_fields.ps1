# t_redact_fields.ps1 - fields, the table model, names (03-features 5.7, PN-01..PN-19, PR-09, PR-10).
#
# Runs the text pass of engine\redact in-process and compares the whole redacted text. All names, addresses and
# numbers are made up. Korean is written as \uXXXX. Failure messages carry case names only.
# This file must stay pure ASCII.

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'lib\testlib.ps1')
$Root = Split-Path -Parent $PSScriptRoot
$Engine = Join-Path $Root 'engine\redact'
foreach ($f in @('detect.ps1', 'mask.ps1', 'labels.ps1', 'table.ps1', 'places.ps1', 'fields.ps1', 'review.ps1', 'recheck.ps1', 'textfile.ps1')) { if (Test-Path -LiteralPath (Join-Path $Engine $f)) { . (Join-Path $Engine $f) } }

$TmpBase = $env:PCGUARD_TEST_TMP
$OwnTmp = [string]::IsNullOrEmpty($TmpBase)
if ($OwnTmp) { $TmpBase = Join-Path $env:TEMP ('pcguard-test-' + [Guid]::NewGuid().ToString('N').Substring(0, 8)) }
$Work = Join-Path $TmpBase 'redact-fields'
New-Item -ItemType Directory -Force -Path $Work | Out-Null

function X {
    # \uXXXX, \n, \t, \r and {at}
    param([string]$Text)
    return [regex]::Unescape($Text).Replace('{at}', [string][char]64)
}

function Invoke-Pass {
    param([string]$Text, [string]$Ext = '.txt', [string[]]$Names = @(), [string]$Lang = 'ko')
    $state = New-PcgRedactState $Lang
    foreach ($n in $Names) { Add-PcgRedactName $state $n 'P-NAME-03' }
    $r = Invoke-PcgRedactTextPass $state $Text $Ext
    $again = Invoke-PcgRedactTextPass $state $r.Text $Ext
    return @{ Text = $r.Text; Count = $r.Count; Again = $again.Count; State = $state }
}

# name, extension, input, expected (N = [name], A = [address], P = [phone], C = [account] markers).
# T-xx = finding of the review the case comes from; '~' = the same defect in another shape; 'not' = must stay as it is.
$Cases = @(
    # label: value
    @('label with colon', '.txt', '\uC131\uBA85: \uAE40\uD559\uC0DD', '\uC131\uBA85: {N}'),
    @('label with a full-width colon, asterisk, explanation in brackets', '.txt', '\uC131 \uBA85(\uD55C\uAE00)*\uFF1A \uAE40\uD559\uC0DD', '\uC131 \uBA85(\uD55C\uAE00)*\uFF1A {N}'),
    @('label behind a bullet and a number', '.txt', '1. \uC774\uB984: \uAE40\uD559\uC0DD\n- \uC8FC\uC18C: \uC5C6\uB294\uC2DC \uAC00\uC9DC\uB85C 12', '1. \uC774\uB984: {N}\n- \uC8FC\uC18C: {A}'),
    @('several fields in one line', '.txt', '\uC131\uBA85: \uAE40\uD559\uC0DD \uC5F0\uB77D\uCC98: 010-0123-4567 \uC8FC\uC18C: \uC5C6\uB294\uC2DC \uAC00\uC9DC\uB85C 12', '\uC131\uBA85: {N} \uC5F0\uB77D\uCC98: {P} \uC8FC\uC18C: {A}'),
    @('field behind the value of another field', '.txt', '\uC0C1\uD0DC: \uC644\uB8CC \uC774\uB984: \uC774\uD558\uB298', '\uC0C1\uD0DC: \uC644\uB8CC \uC774\uB984: {N}'),
    @('English labels', '.txt', 'Name: Alex Sample\nHome address: 12 Nowhere Street, Faketown', 'Name: {N}\nHome address: {A}'),
    @('one-letter value', '.txt', '\uC774\uB984: \uAE40', '\uC774\uB984: {N}'),
    @('several attendees', '.txt', '\uCC38\uC11D\uC790: \uAE40\uD559\uC0DD, \uC774\uD558\uB298\u00B7\uBC15\uBC14\uB2E4 / \uCD5C\uB098\uBB34', '\uCC38\uC11D\uC790: {N}, {N}\u00B7{N} / {N}'),
    @('a number inside a name field keeps its own marker', '.txt', '\uB2F4\uB2F9\uC790: \uAE40\uD559\uC0DD(010-0123-4567)', '\uB2F4\uB2F9\uC790: {N}({P})'),
    @('the second part of a name field is another field', '.txt', '\uB2F4\uB2F9\uC790: \uAE40\uD559\uC0DD, \uC5F0\uB77D\uCC98 010-0123-4567', '\uB2F4\uB2F9\uC790: {N}, \uC5F0\uB77D\uCC98 {P}'),
    @('label <tab> value', '.txt', '\uC131\uBA85\t\uAE40\uD559\uC0DD\n\uC8FC\uC18C\t\uC5C6\uB294\uC2DC \uAC00\uC9DC\uB85C 12', '\uC131\uBA85\t{N}\n\uC8FC\uC18C\t{A}'),
    # not a field
    @('not: product name', '.txt', '\uC0C1\uD488 \uC774\uB984: \uC0AC\uACFC', '\uC0C1\uD488 \uC774\uB984: \uC0AC\uACFC'),
    @('not: contact of the person in charge', '.txt', '\uB2F4\uB2F9\uC790 \uC5F0\uB77D\uCC98: \uC5C6\uC74C', '\uB2F4\uB2F9\uC790 \uC5F0\uB77D\uCC98: \uC5C6\uC74C'),
    @('not: file name, English', '.txt', 'File name: report', 'File name: report'),
    @('not: e-mail address label', '.txt', 'E-mail address: none', 'E-mail address: none'),
    @('not: words that mean there is no value', '.txt', '\uC131\uBA85: \uC5C6\uC74C\n\uB2F4\uB2F9\uC790: \uBBF8\uC815\n\uC774\uB984: -', '\uC131\uBA85: \uC5C6\uC74C\n\uB2F4\uB2F9\uC790: \uBBF8\uC815\n\uC774\uB984: -'),
    @('not: a label word in a sentence', '.txt', '\uC774\uB984\uC744 \uC801\uC5B4 \uC8FC\uC138\uC694. \uC8FC\uC18C\uB294 \uD544\uC694 \uC5C6\uC2B5\uB2C8\uB2E4.', '\uC774\uB984\uC744 \uC801\uC5B4 \uC8FC\uC138\uC694. \uC8FC\uC18C\uB294 \uD544\uC694 \uC5C6\uC2B5\uB2C8\uB2E4.'),
    # tables
    @('csv columns', '.csv', '\uBC88\uD638,\uC774\uB984,\uBA54\uBAA8,\uC8FC\uC18C\n1,\uAE40\uD559\uC0DD,\uC0AC\uACFC,\uC5C6\uB294\uC2DC 1\n2,\uC774\uD558\uB298,\uBC30,\uC5C6\uB294\uC2DC 2', '\uBC88\uD638,\uC774\uB984,\uBA54\uBAA8,\uC8FC\uC18C\n1,{N},\uC0AC\uACFC,{A}\n2,{N},\uBC30,{A}'),
    @('csv: a neighbour header that could be a name stays (major, tree)', '.csv', '\uC774\uB984,\uC804\uACF5\n\uAE40\uD559\uC0DD,\uAD6D\uBB38\n\uC774\uD558\uB298,\uC218\uD559', '\uC774\uB984,\uC804\uACF5\n{N},\uAD6D\uBB38\n{N},\uC218\uD559'),
    @('csv: one-letter names under a header; an unknown header that looks like a name is masked to be safe', '.csv', '\uC774\uB984,\uB098\uBB34\n\uC194,\uC18C\uB098\uBB34\n\uD574,\uAC10\uB098\uBB34', '\uC774\uB984,{N}\n{N},\uC18C\uB098\uBB34\n{N},\uAC10\uB098\uBB34'),
    @('form: the label below is known, the value is masked', '.csv', '\uC131\uBA85,\uAE40\uD559\uC0DD\n\uC804\uACF5,\uAD6D\uBB38\n\uC5F0\uB77D\uCC98,010-0123-4567', '\uC131\uBA85,{N}\n\uC804\uACF5,\uAD6D\uBB38\n\uC5F0\uB77D\uCC98,{P}'),
    @('csv: header words are not masked, blank cells stay', '.csv', '\uC774\uB984,\uAE08\uC561\n\uAE40\uD559\uC0DD,1000\n,2000\n\uCD5C\uB098\uBB34,3000', '\uC774\uB984,\uAE08\uC561\n{N},1000\n,2000\n{N},3000'),
    @('csv: quoted comma and line end, title line on top', '.csv', '\uACE0\uAC1D \uBA85\uB2E8\n\uC774\uB984,\uC8FC\uC18C\n"\uAE40\uD559\uC0DD","\uC5C6\uB294\uC2DC, \uAC00\uC9DC\uB85C 1\n2\uCE35"\n\uC774\uD558\uB298,\uC5C6\uB294\uC2DC 3', '\uACE0\uAC1D \uBA85\uB2E8\n\uC774\uB984,\uC8FC\uC18C\n"{N}","{A}"\n{N},{A}'),
    @('csv: names in one quoted cell', '.csv', '\uD68C\uC758,\uCC38\uC11D\uC790\n\uC6D4\uC694,"\uAE40\uD559\uC0DD, \uC774\uD558\uB298"', '\uD68C\uC758,\uCC38\uC11D\uC790\n\uC6D4\uC694,"{N}, {N}"'),
    @('csv: product name column is not a name column', '.csv', '\uC0C1\uD488 \uC774\uB984,\uC774\uB984\n\uC0AC\uACFC,\uAE40\uD559\uC0DD', '\uC0C1\uD488 \uC774\uB984,\uC774\uB984\n\uC0AC\uACFC,{N}'),
    @('tsv columns', '.tsv', '\uC774\uB984\t\uC804\uD654\n\uAE40\uD559\uC0DD\t010-0123-4567', '\uC774\uB984\t\uC804\uD654\n{N}\t{P}'),
    @('csv with semicolons', '.csv', '\uC774\uB984;\uBA54\uBAA8\n\uAE40\uD559\uC0DD;\uC0AC\uACFC', '\uC774\uB984;\uBA54\uBAA8\n{N};\uC0AC\uACFC'),
    @('comma table inside a text file', '.txt', '\uC548\uB0B4\uBB38\uC785\uB2C8\uB2E4\n\uC774\uB984,\uC5F0\uB77D\uCC98\n\uAE40\uD559\uC0DD,010-0123-4567\n\n\uB05D', '\uC548\uB0B4\uBB38\uC785\uB2C8\uB2E4\n\uC774\uB984,\uC5F0\uB77D\uCC98\n{N},{P}\n\n\uB05D'),
    @('markdown table', '.md', '| \uC774\uB984 | \uBE44\uACE0 |\n|---|---|\n| \uAE40\uD559\uC0DD | \uC0AC\uACFC |\n| \uC774\uD558\uB298 | \uBC30 |', '| \uC774\uB984 | \uBE44\uACE0 |\n|---|---|\n| {N} | \uC0AC\uACFC |\n| {N} | \uBC30 |'),
    @('form: label cells with the value to the right', '.csv', '\uC131\uBA85,\uAE40\uD559\uC0DD,\uC0DD\uB144\uC6D4\uC77C,2030\n\uC8FC\uC18C,\uC5C6\uB294\uC2DC \uAC00\uC9DC\uB85C 12,,\n\uC5F0\uB77D\uCC98,010-0123-4567,\uB2F4\uB2F9\uC790,\uC774\uD558\uB298', '\uC131\uBA85,{N},\uC0DD\uB144\uC6D4\uC77C,2030\n\uC8FC\uC18C,{A},,\n\uC5F0\uB77D\uCC98,{P},\uB2F4\uB2F9\uC790,{N}'),
    @('form: empty cells between label and value', '.csv', '\uC131\uBA85,,,\uAE40\uD559\uC0DD\n\uBE44\uACE0,,,\uC0AC\uACFC', '\uC131\uBA85,,,{N}\n\uBE44\uACE0,,,\uC0AC\uACFC'),
    # ---- the review of 2026-12-30
    @('T-01 the value goes on to the next known label', '.txt', '\uC131\uBA85: \uAC15\uD558\uB298 \uC8FC\uC18C: \uC778\uCC9C\uC2DC \uB0A8\uB3D9\uAD6C \uAD6C\uC6D4\uB85C 77 \uC5F0\uB77D\uCC98: 010-0222-3333', '\uC131\uBA85: {N} \uC8FC\uC18C: {A} \uC5F0\uB77D\uCC98: {P}'),
    @('T-01 last name before the next label', '.txt', '\uCC38\uC11D\uC790: \uAC15\uD558\uB298, \uC724\uBCF4\uB77C, \uCD5C\uBC14\uB2E4 \uC7A5\uC18C: \uBCF8\uAD00 2\uCE35', '\uCC38\uC11D\uC790: {N}, {N}, {N} \uC7A5\uC18C: \uBCF8\uAD00 2\uCE35'),
    @('T-01~ English name before a label', '.txt', 'Name: Mary Jones Phone: 010-0222-3333', 'Name: {N} Phone: {P}'),
    @('T-01~ an unknown word with a colon does not cut a value', '.txt', '\uC8FC\uC18C: \uC5C6\uB294\uC2DC \uAC00\uC9DC\uB85C 12 \uB3D9\uBB38 \uCABD: \uD30C\uB780 \uB300\uBB38', '\uC8FC\uC18C: {A}'),
    @('T-01~ after a comma it does', '.txt', '\uC8FC\uC18C: \uC5C6\uB294\uC2DC \uAC00\uC9DC\uB85C 12, \uBC30\uC1A1\uC2DC\uAC01: \uC800\uB141', '\uC8FC\uC18C: {A}, \uBC30\uC1A1\uC2DC\uAC01: \uC800\uB141'),
    @('T-01~ a remark in brackets in front of the next label', '.txt', '\uC774\uB984: \uAC15\uD558\uB298 (\uB9CC 30\uC138) \uC0DD\uB144\uC6D4\uC77C: 2030-01-01 \uC790\uD0DD \uC8FC\uC18C: \uC5C6\uB294\uC2DC 7', '\uC774\uB984: {N} \uC0DD\uB144\uC6D4\uC77C: 2030-01-01 \uC790\uD0DD \uC8FC\uC18C: {A}'),
    @('T-02 a first value with a context word inside', '.csv', '\uC774\uB984,\uC8FC\uC18C\n\uAC15\uD558\uB298,\uC778\uCC9C\uC2DC \uC740\uD589\uB85C 3\n\uC724\uBCF4\uB77C,\uB300\uC804\uC2DC \uC11C\uAD6C 4', '\uC774\uB984,\uC8FC\uC18C\n{N},{A}\n{N},{A}'),
    @('T-02~ team name in a role column', '.csv', '\uB0A0\uC9DC,\uB2F4\uB2F9\uC790,\uBA54\uBAA8\n2030-02-01,\uC0C1\uB2F4\uC2E4 \uC724\uBCF4\uB77C,\uC644\uB8CC\n2030-02-02,\uAC15\uD558\uB298,\uC644\uB8CC', '\uB0A0\uC9DC,\uB2F4\uB2F9\uC790,\uBA54\uBAA8\n2030-02-01,\uC0C1\uB2F4\uC2E4 {N},\uC644\uB8CC\n2030-02-02,{N},\uC644\uB8CC'),
    @('T-02~ form', '.csv', '\uC8FC\uC18C,\uC131\uB0A8\uC2DC \uC740\uD589\uB3D9 12-3\n\uB2F4\uB2F9\uC790,\uC0C1\uB2F4\uD300 \uBC15\uCCA0\uC218', '\uC8FC\uC18C,{A}\n\uB2F4\uB2F9\uC790,\uC0C1\uB2F4\uD300 {N}'),
    @('T-03 markdown emphasis', '.md', '**\uC131\uBA85:** \uAC15\uD558\uB298\n**\uB2F4\uB2F9\uC790**: \uC724\uBCF4\uB77C\n\n\uAC15\uD558\uB298 \uD559\uC0DD \uBA74\uB2F4. \uC724\uBCF4\uB77C \uBC30\uC815.', '**\uC131\uBA85:** {N}\n**\uB2F4\uB2F9\uC790**: {N}\n\n{N} \uD559\uC0DD \uBA74\uB2F4. {N} \uBC30\uC815.'),
    @('T-03~ emphasis in a table cell', '.md', '| \uC774\uB984 | \uBE44\uACE0 |\n|---|---|\n| **\uAC15\uD558\uB298** | \uC2E0\uADDC |\n\n\uAC15\uD558\uB298 \uC7AC\uBC29\uBB38', '| \uC774\uB984 | \uBE44\uACE0 |\n|---|---|\n| **{N}** | \uC2E0\uADDC |\n\n{N} \uC7AC\uBC29\uBB38'),
    @('T-04 department and title around the name', '.txt', '\uB2F4\uB2F9\uC790: \uCD1D\uBB34\uD300 \uAC15\uD558\uB298 \uB300\uB9AC\n\uCD1D\uBB34\uD300 \uACF5\uC9C0: \uAC15\uD558\uB298 \uB300\uB9AC\uAC00 \uAD50\uC721\uD568.', '\uB2F4\uB2F9\uC790: \uCD1D\uBB34\uD300 {N} \uB300\uB9AC\n\uCD1D\uBB34\uD300 \uACF5\uC9C0: {N} \uB300\uB9AC\uAC00 \uAD50\uC721\uD568.'),
    @('T-04~ title written onto the name', '.txt', '\uC791\uC131\uC790: \uC724\uBCF4\uB77C\uACFC\uC7A5\n\uB2F4\uB2F9\uC790: \uAE40\uBBFC\uC815\uB300\uB9AC\n\uC724\uBCF4\uB77C \uD655\uC778. \uAE40\uBBFC\uC815 \uD655\uC778.', '\uC791\uC131\uC790: {N}\uACFC\uC7A5\n\uB2F4\uB2F9\uC790: {N}\uB300\uB9AC\n{N} \uD655\uC778. {N} \uD655\uC778.'),
    @('T-04~ names that end like a title or a room', '.txt', '\uB2F4\uB2F9\uC790: \uAE40\uB3C4\uD615\n\uB2F4\uB2F9\uC790: \uAE40\uC740\uC2E4\n\uAE40\uB3C4\uD615, \uAE40\uC740\uC2E4 \uCC38\uC11D', '\uB2F4\uB2F9\uC790: {N}\n\uB2F4\uB2F9\uC790: {N}\n{N}, {N} \uCC38\uC11D'),
    @('T-05 empty line in a csv', '.csv', '\uC774\uB984,\uC8FC\uC18C\n\uAC15\uD558\uB298,\uC778\uCC9C\uC2DC \uB0A8\uB3D9\uAD6C 7\n\n\uC724\uBCF4\uB77C,\uB300\uC804\uC2DC \uC11C\uAD6C 4', '\uC774\uB984,\uC8FC\uC18C\n{N},{A}\n\n{N},{A}'),
    @('T-05~ row of empty cells', '.csv', '\uC774\uB984,\uC8FC\uC18C\n\uAC15\uD558\uB298,\uC778\uCC9C\uC2DC \uB0A8\uB3D9\uAD6C 7\n,\n\uC724\uBCF4\uB77C,\uB300\uC804\uC2DC \uC11C\uAD6C 4', '\uC774\uB984,\uC8FC\uC18C\n{N},{A}\n,\n{N},{A}'),
    @('T-05~ tab table in a text', '.txt', '\uC774\uB984\t\uC804\uD654\n\uAC15\uD558\uB298\t010-0222-3333\n\n\uC724\uBCF4\uB77C\t010-0222-3334', '\uC774\uB984\t\uC804\uD654\n{N}\t{P}\n\n{N}\t{P}'),
    @('T-06 short bank names anywhere in the line', '.txt', '\uC1A1\uAE08 \uD558\uB098 \uC724\uBCF4\uB77C 123-910222-33307\n123-910222-33308 \uD558\uB098 \uC724\uBCF4\uB77C\n\uCE74\uBC45 3333-02-7654321', '\uC1A1\uAE08 \uD558\uB098 \uC724\uBCF4\uB77C {C}\n{C} \uD558\uB098 \uC724\uBCF4\uB77C\n\uCE74\uBC45 {C}'),
    @('T-06~ others', '.txt', '\uD1A0\uBC45 \uAC15\uD558\uB298 1000-1234-5678\n3021-0123-4567-82 \uC6B0\uB9AC', '\uD1A0\uBC45 \uAC15\uD558\uB298 {C}\n{C} \uC6B0\uB9AC'),
    @('T-07 party marks in front of the label', '.txt', '[\uAC11] \uC131\uBA85: \uAC15\uD558\uB298\n<\uBCD1> \uC131\uBA85: \uC724\uBCF4\uB77C\n(\uC815) \uC8FC\uC18C: \uC5C6\uB294\uC2DC 7\n\uC131\uBA85[\uD55C\uAE00]: \uD55C\uB9C8\uC74C', '[\uAC11] \uC131\uBA85: {N}\n<\uBCD1> \uC131\uBA85: {N}\n(\uC815) \uC8FC\uC18C: {A}\n\uC131\uBA85[\uD55C\uAE00]: {N}'),
    @('T-07~ square, bullet, Korean counting', '.txt', '\u25A0 \uC131\uBA85: \uAC15\uD558\uB298\n\u3010\uC744\u3011 \uC131\uBA85: \uC724\uBCF4\uB77C\n\uAC00. \uC8FC\uC18C: \uC5C6\uB294\uC2DC 7', '\u25A0 \uC131\uBA85: {N}\n\u3010\uC744\u3011 \uC131\uBA85: {N}\n\uAC00. \uC8FC\uC18C: {A}'),
    @('T-08 CR alone ends a line', '.csv', '\uC774\uB984,\uC8FC\uC18C\r\uAC15\uD558\uB298,\uC778\uCC9C\uC2DC \uB0A8\uB3D9\uAD6C 7\r\uC724\uBCF4\uB77C,\uB300\uC804\uC2DC \uC11C\uAD6C 4\r', '\uC774\uB984,\uC8FC\uC18C\r{N},{A}\r{N},{A}\r'),
    @('T-08~ in a text', '.txt', '\uC131\uBA85: \uAC15\uD558\uB298\r\uC8FC\uC18C: \uC5C6\uB294\uC2DC 7\r', '\uC131\uBA85: {N}\r\uC8FC\uC18C: {A}\r'),
    @('T-09 not: a conversation', '.txt', '\uC0C1\uB2F4\uC790: \uBC18\uAC11\uC2B5\uB2C8\uB2E4, \uC9C0\uB09C\uC8FC \uACFC\uC81C\uB294 \uD558\uC168\uB098\uC694?\n\uD559\uBD80\uBAA8: \uB124, \uC9C0\uB09C\uC8FC \uACFC\uC81C\uB294 \uB2E4 \uD588\uC5B4\uC694.\n\uAE30\uB85D: \uC9C0\uB09C\uC8FC \uACFC\uC81C \uC644\uB8CC', '\uC0C1\uB2F4\uC790: \uBC18\uAC11\uC2B5\uB2C8\uB2E4, \uC9C0\uB09C\uC8FC \uACFC\uC81C\uB294 \uD558\uC168\uB098\uC694?\n\uD559\uBD80\uBAA8: \uB124, \uC9C0\uB09C\uC8FC \uACFC\uC81C\uB294 \uB2E4 \uD588\uC5B4\uC694.\n\uAE30\uB85D: \uC9C0\uB09C\uC8FC \uACFC\uC81C \uC644\uB8CC'),
    @('T-09~ not: short answers', '.txt', '\uC0C1\uB2F4\uC790: \uC548\uB155\uD558\uC138\uC694. \uC774\uBC88 \uC8FC\uB294 \uC5B4\uB560\uB098\uC694\n\uD559\uC0DD: \uC815\uB9D0 \uC88B\uC558\uC5B4\uC694\n\uC0C1\uB2F4\uC790: \uC624\uB298, \uB0B4\uC77C \uAC00\uB2A5?\n\uC624\uB298\uC740 \uC5EC\uAE30\uAE4C\uC9C0', '\uC0C1\uB2F4\uC790: \uC548\uB155\uD558\uC138\uC694. \uC774\uBC88 \uC8FC\uB294 \uC5B4\uB560\uB098\uC694\n\uD559\uC0DD: \uC815\uB9D0 \uC88B\uC558\uC5B4\uC694\n\uC0C1\uB2F4\uC790: \uC624\uB298, \uB0B4\uC77C \uAC00\uB2A5?\n\uC624\uB298\uC740 \uC5EC\uAE30\uAE4C\uC9C0'),
    @('T-10 name first, the rest of the sentence stays', '.txt', '\uBCF4\uD638\uC790: \uAC15\uD558\uB298, \uBAA8\uB808 \uC800\uB141 \uBC29\uBB38\n\uB2F4\uB2F9\uC790: \uC724\uBCF4\uB77C \uB300\uB9AC\uAC00 \uBCF4\uACE0\uC11C\uB97C \uC81C\uCD9C\uD568\n\uBAA8\uB808\uB294 \uD734\uC77C.', '\uBCF4\uD638\uC790: {N}, \uBAA8\uB808 \uC800\uB141 \uBC29\uBB38\n\uB2F4\uB2F9\uC790: {N} \uB300\uB9AC\uAC00 \uBCF4\uACE0\uC11C\uB97C \uC81C\uCD9C\uD568\n\uBAA8\uB808\uB294 \uD734\uC77C.'),
    @('T-10~ not: departments, times, titles', '.txt', '\uC791\uC131\uC790: \uAD00\uB9AC\uD300\n\uB2F4\uB2F9\uC790: \uB0B4\uC77C \uD655\uC778 \uC608\uC815\n\uB2F4\uB2F9\uC790: \uD300\uC7A5\n\uAD00\uB9AC\uD300 \uC2B9\uC778. \uB0B4\uC77C\uC740 \uD734\uBB34. \uD300\uC7A5 \uD68C\uC758.', '\uC791\uC131\uC790: \uAD00\uB9AC\uD300\n\uB2F4\uB2F9\uC790: \uB0B4\uC77C \uD655\uC778 \uC608\uC815\n\uB2F4\uB2F9\uC790: \uD300\uC7A5\n\uAD00\uB9AC\uD300 \uC2B9\uC778. \uB0B4\uC77C\uC740 \uD734\uBB34. \uD300\uC7A5 \uD68C\uC758.'),
    @('T-11 a value that is also a label', '.csv', '\uC774\uB984,\uC9C1\uC704,\uBE44\uACE0\n\uAC15\uD558\uB298,\uB300\uD45C,\uD300\uC7A5 \uD68C\uC758\n\uC724\uBCF4\uB77C,\uD300\uC7A5,\uB0B4\uC77C \uD734\uBB34\n\uC774\uC194,\uC0AC\uC6D0,x', '\uC774\uB984,\uC9C1\uC704,\uBE44\uACE0\n{N},\uB300\uD45C,\uD300\uC7A5 \uD68C\uC758\n{N},\uD300\uC7A5,\uB0B4\uC77C \uD734\uBB34\n{N},\uC0AC\uC6D0,x'),
    @('T-11~ relation', '.csv', '\uC774\uB984,\uAD00\uACC4,\uBE44\uACE0\n\uAC15\uD558\uB298,\uBCF4\uD638\uC790,\uC2E0\uADDC\n\uC724\uBCF4\uB77C,\uD559\uC0DD,\uC2E0\uADDC\n\uCD5C\uBC14\uB2E4,\uD559\uC0DD,\uD559\uC0DD \uD560\uC778', '\uC774\uB984,\uAD00\uACC4,\uBE44\uACE0\n{N},\uBCF4\uD638\uC790,\uC2E0\uADDC\n{N},\uD559\uC0DD,\uC2E0\uADDC\n{N},\uD559\uC0DD,\uD559\uC0DD \uD560\uC778'),
    @('T-12 markdown form: labels below stay', '.md', '| \uC774\uB984 | \uAC15\uD558\uB298 |\n|---|---|\n| \uAD00\uC2EC\uBD84\uC57C | \uC601\uC5B4 |\n| \uC9C4\uD589\uC0C1\uD669 | \uC644\uB8CC |\n\n\uC9C4\uD589\uC0C1\uD669 \uACF5\uC720', '| \uC774\uB984 | {N} |\n|---|---|\n| \uAD00\uC2EC\uBD84\uC57C | \uC601\uC5B4 |\n| \uC9C4\uD589\uC0C1\uD669 | \uC644\uB8CC |\n\n\uC9C4\uD589\uC0C1\uD669 \uACF5\uC720'),
    @('T-12~ other labels', '.md', '| \uC131\uBA85 | \uAC15\uD558\uB298 |\n|---|---|\n| \uD76C\uB9DD\uACFC\uBAA9 | \uC218\uD559 |\n| \uC870\uCE58 | \uBCF4\uCDA9 \uC218\uC5C5 |\n\n\uC870\uCE58 \uC644\uB8CC', '| \uC131\uBA85 | {N} |\n|---|---|\n| \uD76C\uB9DD\uACFC\uBAA9 | \uC218\uD559 |\n| \uC870\uCE58 | \uBCF4\uCDA9 \uC218\uC5C5 |\n\n\uC870\uCE58 \uC644\uB8CC'),
    @('T-13 particles behind a two-letter name', '.txt', '\uC131\uBA85: \uBBFC\uC218\n\uBBFC\uC218\uD55C\uD14C \uC5F0\uB77D. \uBBFC\uC218\uAE4C\uC9C0, \uBBFC\uC218\uBD80\uD130, \uBBFC\uC218\uB124, \uBBFC\uC218\uC57C, \uBBFC\uC218\uCC98\uB7FC', '\uC131\uBA85: {N}\n{N}\uD55C\uD14C \uC5F0\uB77D. {N}\uAE4C\uC9C0, {N}\uBD80\uD130, {N}\uB124, {N}\uC57C, {N}\uCC98\uB7FC'),
    @('T-13~ more of them, and a longer word', '.txt', '\uC131\uBA85: \uC774\uC194\n\uC774\uC194\uBCF4\uB2E4, \uC774\uC194\uB77C\uACE0, \uC774\uC194\uC324, \uC774\uC194 \uC5B4\uBA38\uB2C8. \uC774\uC194\uAE38', '\uC131\uBA85: {N}\n{N}\uBCF4\uB2E4, {N}\uB77C\uACE0, {N}\uC324, {N} \uC5B4\uBA38\uB2C8. \uC774\uC194\uAE38'),
    @('T-14 surname apart', '.txt', '\uC131\uBA85: \uAC15 \uD558\uB298\n\uB2F4\uB2F9\uC790: \uC724\uBCF4\uB77C\n\uAC15\uD558\uB298 \uBC29\uBB38. \uC724 \uBCF4\uB77C \uD655\uC778. \uC724 \uBCF4 \uB77C \uD655\uC778.', '\uC131\uBA85: {N}\n\uB2F4\uB2F9\uC790: {N}\n{N} \uBC29\uBB38. {N} \uD655\uC778. {N} \uD655\uC778.'),
    @('T-14~ two-syllable surname', '.txt', '\uC131\uBA85: \uB0A8\uAD81 \uBBFC\uC218\n\uB0A8\uAD81\uBBFC\uC218 \uD655\uC778', '\uC131\uBA85: {N}\n{N} \uD655\uC778'),
    @('T-15 an address with a comma again', '.csv', '\uC774\uB984,\uC8FC\uC18C,\uBE44\uACE0\n\uAC15\uD558\uB298,"\uC778\uCC9C\uC2DC \uB0A8\uB3D9\uAD6C 77, 3\uB3D9","\uBC1C\uC1A1\uC9C0 \uC778\uCC9C\uC2DC \uB0A8\uB3D9\uAD6C 77, 3\uB3D9"', '\uC774\uB984,\uC8FC\uC18C,\uBE44\uACE0\n{N},"{A}","\uBC1C\uC1A1\uC9C0 {A}"'),
    @('T-15~ in a form line', '.txt', '\uC8FC\uC18C: \uC5C6\uB294\uC2DC \uAC00\uC9DC\uB85C 12, 3\uB3D9 5\uD638\n\uBC1C\uC1A1: \uC5C6\uB294\uC2DC \uAC00\uC9DC\uB85C 12, 3\uB3D9 5\uD638', '\uC8FC\uC18C: {A}\n\uBC1C\uC1A1: {A}'),
    @('T-16 a comma row with another number of cells', '.txt', '\uC774\uB984,\uC8FC\uC18C,\uC804\uD654\n\uAC15\uD558\uB298,\uC778\uCC9C\uC2DC \uB0A8\uB3D9\uAD6C,010-0222-3333\n\uC724\uBCF4\uB77C,\uB300\uC804\uC2DC \uC11C\uAD6C, 2\uCE35,010-0222-3334\n\uCD5C\uBC14\uB2E4,\uAD11\uC8FC\uC2DC \uBD81\uAD6C,010-0222-3335', '\uC774\uB984,\uC8FC\uC18C,\uC804\uD654\n{N},{A},{P}\n{N},{A}, 2\uCE35,{P}\n{N},{A},{P}'),
    @('T-16~ blanks behind the commas', '.txt', '\uC774\uB984, \uC804\uD654, \uC8FC\uC18C\n\uAC15\uD558\uB298, 010-0222-3333, \uC778\uCC9C\uC2DC \uB0A8\uB3D9\uAD6C', '\uC774\uB984, \uC804\uD654, \uC8FC\uC18C\n{N}, {P}, {A}'),
    @('T-17 account and phone with blanks', '.txt', '\uD558\uB098\uC740\uD589 123 910222 33307 010 0222 3333', '\uD558\uB098\uC740\uD589 {C} {P}'),
    @('T-17~ other bank, other lengths', '.txt', '\uC6B0\uB9AC\uC740\uD589 110 234 567890 010 0123 4567\n\uC2E0\uD55C\uC740\uD589 110 234567 010 0123 4567', '\uC6B0\uB9AC\uC740\uD589 {C} {P}\n\uC2E0\uD55C\uC740\uD589 {C} {P}'),
    @('T-18 lost zero in a csv', '.csv', '\uC774\uB984,\uC804\uD654\uBC88\uD638\n\uAC15\uD558\uB298,1002223333\n\uC724\uBCF4\uB77C,01002223334', '\uC774\uB984,\uC804\uD654\uBC88\uD638\n{N},{P}\n{N},{P}'),
    @('T-18~ HP, tsv, and not under an amount', '.tsv', 'H.P\t\uBE44\uC0C1\uC5F0\uB77D\uB9DD\t\uAE08\uC561\n1002223333\t1002223334\t1002223335', 'H.P\t\uBE44\uC0C1\uC5F0\uB77D\uB9DD\t\uAE08\uC561\n{P}\t{P}\t1002223335'),
    @('T-19 role and name word together', '.txt', '\uADFC\uB85C\uC790 \uC131\uBA85: \uAC15\uD558\uB298\n\uACE0\uAC1D \uC131\uD568: \uC724\uBCF4\uB77C\n\uB2F4\uB2F9: \uCD5C\uBC14\uB2E4\n\uC784\uCC28\uC778 \uC8FC\uC18C: \uC5C6\uB294\uC2DC 7', '\uADFC\uB85C\uC790 \uC131\uBA85: {N}\n\uACE0\uAC1D \uC131\uD568: {N}\n\uB2F4\uB2F9: {N}\n\uC784\uCC28\uC778 \uC8FC\uC18C: {A}'),
    @('T-19~ more roles', '.txt', '\uB0B4\uB2F4\uC790: \uD64D\uAC00\uC628\n\uC0C1\uB2F4\uAD50\uC0AC: \uBC15\uB2E4\uC19C\n\uD559\uBD80\uBAA8 \uC131\uD568: \uCD5C\uB9C8\uB8E8\n\uD559\uAD50 \uC8FC\uC18C: \uC5C6\uB294\uC2DC 7', '\uB0B4\uB2F4\uC790: {N}\n\uC0C1\uB2F4\uAD50\uC0AC: {N}\n\uD559\uBD80\uBAA8 \uC131\uD568: {N}\n\uD559\uAD50 \uC8FC\uC18C: {A}'),
    @('T-20 brackets at the end', '.txt', '\uC131\uBA85 : \uAC15\uD558\uB298 (\uC778)\n\uB300\uD45C\uC790 : \uC724\uBCF4\uB77C(\uC11C\uBA85)', '\uC131\uBA85 : {N}\n\uB300\uD45C\uC790 : {N}(\uC11C\uBA85)'),
    @('T-20~ in a cell', '.csv', '\uC774\uB984,\uBE44\uACE0\n\uCD5C\uBC14\uB2E4(\uBAA8),\uC5C6\uC74C', '\uC774\uB984,\uBE44\uACE0\n{N},\uC5C6\uC74C'),
    @('PN-05 two header lines', '.csv', '\uBC88\uD638,\uC131\uBA85,\uC5F0\uB77D\uCC98,,\uC8FC\uC18C\n,,\uC9D1\uC804\uD654,\uD734\uB300\uD3F0,\n1,\uAC15\uD558\uB298,02-012-3456,1001234567,\uC5C6\uB294\uC2DC 7', '\uBC88\uD638,\uC131\uBA85,\uC5F0\uB77D\uCC98,,\uC8FC\uC18C\n,,\uC9D1\uC804\uD654,\uD734\uB300\uD3F0,\n1,{N},{P},{P},{A}'),
    @('PN-05 two tables, and information above a table', '.csv', '\uC791\uC131\uC77C,\uC624\uB298,\uBD80\uC11C,\uC601\uC5C5\n\uBC88\uD638,\uC131\uBA85,\uD734\uB300\uD3F0\n1,\uAC15\uD558\uB298,1001234567\n\n\uD488\uBAA9,\uC218\uB7C9,\uBE44\uACE0\n\uC0AC\uACFC,3,\uB2F4\uB2F9 \uC5C6\uC74C', '\uC791\uC131\uC77C,\uC624\uB298,\uBD80\uC11C,\uC601\uC5C5\n\uBC88\uD638,\uC131\uBA85,\uD734\uB300\uD3F0\n1,{N},{P}\n\n\uD488\uBAA9,\uC218\uB7C9,\uBE44\uACE0\n\uC0AC\uACFC,3,\uB2F4\uB2F9 \uC5C6\uC74C'),
    @('PN-05 the first cell below the header is empty', '.csv', '\uC774\uB984,\uBD80\uC11C\n,\uAC00\n\uAC15\uD558\uB298,\uB098', '\uC774\uB984,\uBD80\uC11C\n,\uAC00\n{N},\uB098'),
    @('PN-05 form with an account in the second line', '.csv', '\uC131\uBA85,\uAC15\uD558\uB298\n\uC18C\uC18D,\uC601\uC5C5\uBD80\n\uACC4\uC88C\uBC88\uD638,110-234-567890\n\uC5F0\uB77D\uCC98,1001234567', '\uC131\uBA85,{N}\n\uC18C\uC18D,\uC601\uC5C5\uBD80\n\uACC4\uC88C\uBC88\uD638,{C}\n\uC5F0\uB77D\uCC98,{P}'),
    @('PN-05 form with a section in front', '.csv', '\uC2E0\uCCAD\uC778,\uC131\uBA85,\uAC15\uD558\uB298,\uC0DD\uB144\uC6D4\uC77C,2037-01-02\n,\uC8FC\uC18C,\uC5C6\uB294\uC2DC 7,\uC5F0\uB77D\uCC98,1001234567\n\uBCF4\uD638\uC790,\uC131\uBA85,\uBC15\uBC14\uB2E4,\uAD00\uACC4,\uBAA8', '\uC2E0\uCCAD\uC778,\uC131\uBA85,{N},\uC0DD\uB144\uC6D4\uC77C,2037-01-02\n,\uC8FC\uC18C,{A},\uC5F0\uB77D\uCC98,{P}\n\uBCF4\uD638\uC790,\uC131\uBA85,{N},\uAD00\uACC4,\uBAA8'),
    @('PN-05 names without a Korean surname, next to an unknown header', '.csv', '\uC774\uB984,\uD3EC\uC9C0\uC158,\uC804\uD654\n\uB85C\uB9CC,\uAC00\uB4DC,010-0123-4567\n\uC194\uB77C,\uC13C\uD130\uBC31,010-0123-4568', '\uC774\uB984,\uD3EC\uC9C0\uC158,\uC804\uD654\n{N},\uAC00\uB4DC,{P}\n{N},\uC13C\uD130\uBC31,{P}'),
    @('a masked cell is no label for its neighbour in the next round', '.md', '| \uC131\uBA85: \uAC15\uD558\uB298 | \uAC00\uC785 \uBB38\uC758 \uB0B4\uC6A9 |\n| \uC131\uBA85: \uC724\uBCF4\uB77C | \uAD50\uC7AC \uC2E0\uCCAD |', '| \uC131\uBA85: {N} | \uAC00\uC785 \uBB38\uC758 \uB0B4\uC6A9 |\n| \uC131\uBA85: {N} | \uAD50\uC7AC \uC2E0\uCCAD |'),
    @('PN-09 a long text behind a name label is masked, but gives no names', '.txt', '\uC774\uB984: \uD655\uC7A5\uC790\uAC00 \uB450 \uAC1C\uC778 \uD30C\uC77C(\uD655\uC7A5\uC790 \uC704\uC7A5, \uAE34 \uACF5\uBC31)\uCC98\uB7FC \uB208\uC5D0 \uC798 \uC548 \uB744\uAC8C \uB9CC\uB4E0 \uAC83\uC744 \uB9D0\uD558\uBA70 \uC870\uC2EC\uD574\uC57C \uD569\uB2C8\uB2E4\n\uAE00\uC790 \uC704\uC7A5, \uACF5\uBC31', '\uC774\uB984: {N}\n\uAE00\uC790 \uC704\uC7A5, \uACF5\uBC31'),
    @('PN-05 two labels in one header', '.csv', '\uC131\uBA85/\uC5F0\uB77D\uCC98,\uBE44\uACE0\n\uAC15\uD558\uB298 010-0123-4567,x', '\uC131\uBA85/\uC5F0\uB77D\uCC98,\uBE44\uACE0\n{N} {P},x'),
    @('PW-11 a number seen once is masked everywhere, however written', '.txt', '\uC804\uD654 010-0123-4567\n\uC8FC\uBB38 01001234567, \uAD00\uB9AC 1001234567, 010.0123.4567', '\uC804\uD654 {P}\n\uC8FC\uBB38 {P}, \uAD00\uB9AC {P}, {P}'),
    @('PW-11 encoded address', '.txt', 'student.test{at}example.com\nhttps://example.com/?m=student.test%40example.com', '{E}\nhttps://example.com/?m={E}'),
    # ---- the second review of 2026-12-30
    @('REAL-01 label letters with several blanks between them', '.txt', '\uC131    \uBA85 : \uBB38\uC11C\uC544\n\uC8FC    \uC18C : \uC5C6\uB294\uC2DC \uAC00\uC0C1\uB85C 1\n\uC608  \uAE08  \uC8FC : \uAC15\uD558\uB298\n\uBB38\uC11C\uC544\uC640 \uAC15\uD558\uB298\uC774 \uC11C\uBA85\uD568.', '\uC131    \uBA85 : {N}\n\uC8FC    \uC18C : {A}\n\uC608  \uAE08  \uC8FC : {N}\n{N}\uC640 {N}\uC774 \uC11C\uBA85\uD568.'),
    @('REAL-01~ behind a party mark and behind another field', '.txt', '(\uADFC\uB85C\uC790) \uC8FC    \uC18C : \uC5C6\uB294\uC2DC \uAC00\uC0C1\uB85C 22\n        \uC131    \uBA85 : \uC784\uB3C4\uD604 (\uC11C\uBA85)\n\uC5F0\uB77D\uCC98 : 02-0123-4567    \uC131  \uBA85 : \uC724\uBCF4\uB77C\n\uC784\uB3C4\uD604\uC740 \uACC4\uC57D\uD55C\uB2E4.', '(\uADFC\uB85C\uC790) \uC8FC    \uC18C : {A}\n        \uC131    \uBA85 : {N}\n\uC5F0\uB77D\uCC98 : {P}    \uC131  \uBA85 : {N}\n{N}\uC740 \uACC4\uC57D\uD55C\uB2E4.'),
    @('REAL-02 a form with an unknown label below the name', '.md', '| \uC131\uBA85 | \uD64D\uC11C\uC724 |\n|---|---|\n| \uC2E0\uCCAD\uC0AC\uC720 | \uB3D9\uC544\uB9AC \uC5F0\uC2B5 |\n| \uC5F0\uB77D\uCC98 | 010-0111-2222 |\n\n\uC2E0\uCCAD\uC0AC\uC720\uB294 \uC0AC\uC2E4\uACFC \uAC19\uC2B5\uB2C8\uB2E4. \uD64D\uC11C\uC724 \uD559\uC0DD\uC774 \uC81C\uCD9C\uD568.', '| \uC131\uBA85 | {N} |\n|---|---|\n| \uC2E0\uCCAD\uC0AC\uC720 | \uB3D9\uC544\uB9AC \uC5F0\uC2B5 |\n| \uC5F0\uB77D\uCC98 | {P} |\n\n\uC2E0\uCCAD\uC0AC\uC720\uB294 \uC0AC\uC2E4\uACFC \uAC19\uC2B5\uB2C8\uB2E4. {N} \uD559\uC0DD\uC774 \uC81C\uCD9C\uD568.'),
    @('REAL-02~ four cells in the first row', '.csv', '\uC131\uBA85,\uD64D\uC11C\uC724,\uC5F0\uB77D\uCC98,010-0111-2222\n\uC0AC\uACE0\uC77C\uC2DC,\uC5B4\uC81C \uC624\uD6C4,\uC0AC\uACE0\uACBD\uC704,\uBBF8\uB044\uB7EC\uC9D0\n\uAE30\uD0C0,\uD64D\uC11C\uC724 \uC8FC\uC784\uC774 \uC2E0\uACE0,,', '\uC131\uBA85,{N},\uC5F0\uB77D\uCC98,{P}\n\uC0AC\uACE0\uC77C\uC2DC,\uC5B4\uC81C \uC624\uD6C4,\uC0AC\uACE0\uACBD\uC704,\uBBF8\uB044\uB7EC\uC9D0\n\uAE30\uD0C0,{N} \uC8FC\uC784\uC774 \uC2E0\uACE0,,'),
    @('REAL-03 letters in brackets behind a spaced name', '.txt', '\uC9C0\uC6D0\uC790 : \uAE40 \uC601 \uD76C (\uC778)\n\uBCF4\uD638\uC790 : \uAD6D \uC0C1 \uD638 (\uBD80)\n\uBCF4\uD638\uC790 : \uBC15 \uBBFC \uC815 (\uBAA8)\n\uAE40\uC601\uD76C, \uAD6D\uC0C1\uD638, \uBC15\uBBFC\uC815 \uB3D9\uD589', '\uC9C0\uC6D0\uC790 : {N} (\uC778)\n\uBCF4\uD638\uC790 : {N} (\uBD80)\n\uBCF4\uD638\uC790 : {N} (\uBAA8)\n{N}, {N}, {N} \uB3D9\uD589'),
    @('REAL-03~ strong label, and in a column', '.csv', '\uC774\uB984,\uBCF4\uD638\uC790\n\uD55C \uAC00 \uB78C (\uC778),\uB958 \uC9C4 \uC11D (\uBD80)\n\uC724\uBCF4\uB77C,\uAC15\uD558\uB298\n\uBA54\uBAA8,\uD55C\uAC00\uB78C\uACFC \uB958\uC9C4\uC11D', '\uC774\uB984,\uBCF4\uD638\uC790\n{N},{N} (\uBD80)\n{N},{N}\n\uBA54\uBAA8,{N}\uACFC {N}'),
    @('REAL-04 the name in several scripts', '.csv', '\uC131\uBA85,(\uD55C\uAE00) \uAE40\uAC00\uB78C,(\uD55C\uC790) \u91D1\u4F73\u85CD\n\uC131\uBA85,\uD55C\uAE00,\uAE40\uAC00\uB78C,\uD55C\uC790,\u91D1\u4F73\u85CD\n\uC0DD\uB144\uC6D4\uC77C,2031,,,\n\uBE44\uACE0,\uD55C\uAE00\uACFC \uD55C\uC790 \uBCD1\uAE30,,,', '\uC131\uBA85,{N},{N}\n\uC131\uBA85,\uD55C\uAE00,{N},\uD55C\uC790,{N}\n\uC0DD\uB144\uC6D4\uC77C,2031,,,\n\uBE44\uACE0,\uD55C\uAE00\uACFC \uD55C\uC790 \uBCD1\uAE30,,,'),
    @('REAL-04~ below each other', '.csv', '\uC131\uBA85,\uD55C\uAE00,\uAE40\uAC00\uB78C\n,\uD55C\uC790,\u91D1\u4F73\u85CD\n,\uC601\uBB38,KIM GARAM\n\uBE44\uACE0,\uAE40\uAC00\uB78C \uD655\uC778,', '\uC131\uBA85,\uD55C\uAE00,{N}\n,\uD55C\uC790,{N}\n,\uC601\uBB38,{N}\n\uBE44\uACE0,{N} \uD655\uC778,'),
    @('REAL-04~ in a line', '.txt', '\uC131\uBA85 : \uAE40\uAC00\uB78C (\uD55C\uC790: \u91D1\u4F73\u85CD)\n\uC131\uBA85(\uD55C\uAE00) : \uAE40\uAC00\uB78C   \uC131\uBA85(\uD55C\uC790) : \u91D1\u4F73\u85CD', '\uC131\uBA85 : {N} (\uD55C\uC790: {N})\n\uC131\uBA85(\uD55C\uAE00) : {N}   \uC131\uBA85(\uD55C\uC790) : {N}'),
    @('REAL-05 representative with the name beside it, below another header', '.csv', '\uB9E4\uC218\uC778,\uC131\uBA85,\uC724\uBCF4\uB77C,\uC804\uD654,010-0444-5555\n\uC784\uCC28\uC778,\uC8FC\uBBFC\uB4F1\uB85D\uBC88\uD638,370115-3234564,\uC804\uD654,010-0444-5556\n\uC911\uAC1C\uC5C5\uC790,\uC0AC\uBB34\uC18C\uBA85\uCE6D,\uD589\uBCF5\uBD80\uB3D9\uC0B0,\uB300\uD45C,\uD0C1\uC601\uC218\n\uD0C1\uC601\uC218 \uD655\uC778', '\uB9E4\uC218\uC778,\uC131\uBA85,{N},\uC804\uD654,{P}\n\uC784\uCC28\uC778,\uC8FC\uBBFC\uB4F1\uB85D\uBC88\uD638,{R},\uC804\uD654,{P}\n\uC911\uAC1C\uC5C5\uC790,\uC0AC\uBB34\uC18C\uBA85\uCE6D,\uD589\uBCF5\uBD80\uB3D9\uC0B0,\uB300\uD45C,{N}\n{N} \uD655\uC778'),
    @('REAL-05~ label in the first column', '.csv', '\uBC88\uD638,\uAD6C\uBD84,\uC804\uD654\n1,\uBCF8\uC810,02-0123-4567\n2,\uC9C0\uC810,02-0123-4568\n\uB300\uD45C,\uD0C1\uC601\uC218 (\uC778),', '\uBC88\uD638,\uAD6C\uBD84,\uC804\uD654\n1,\uBCF8\uC810,{P}\n2,\uC9C0\uC810,{P}\n\uB300\uD45C,{N} (\uC778),'),
    @('REAL-06 the header beside the person in charge', '.md', '| \uC5C5\uBB34 | \uB2F4\uB2F9 | \uAE30\uD55C |\n|---|---|---|\n| \uC124\uCE58 | \uC11C\uC900\uD638 | 12/20 |\n| \uC810\uAC80 | \uC548\uC18C\uB77C | 12/24 |\n\n\uBAA8\uB4E0 \uC5C5\uBB34\uB294 \uAE30\uD55C \uB0B4\uC5D0 \uC644\uB8CC\uD558\uACE0 \uAE30\uD55C \uC5F0\uC7A5\uC740 \uD611\uC758\uD55C\uB2E4.', '| \uC5C5\uBB34 | \uB2F4\uB2F9 | \uAE30\uD55C |\n|---|---|---|\n| \uC124\uCE58 | {N} | 12/20 |\n| \uC810\uAC80 | {N} | 12/24 |\n\n\uBAA8\uB4E0 \uC5C5\uBB34\uB294 \uAE30\uD55C \uB0B4\uC5D0 \uC644\uB8CC\uD558\uACE0 \uAE30\uD55C \uC5F0\uC7A5\uC740 \uD611\uC758\uD55C\uB2E4.'),
    @('REAL-06~ other headers, one known label', '.csv', '\uC774\uC288,\uB2F4\uB2F9\uC790,\uC9C4\uCC99,\uC6B0\uC120\uC21C\uC704\n\uC11C\uBC84 \uC810\uAC80,\uC11C\uC900\uD638,50%,\uC0C1\n\uD654\uBA74 \uC218\uC815,\uC548\uC18C\uB77C,30%,\uD558\n\uC9C4\uCC99 \uC0C1\uD669\uC740 \uC6B0\uC120\uC21C\uC704\uB300\uB85C', '\uC774\uC288,\uB2F4\uB2F9\uC790,\uC9C4\uCC99,\uC6B0\uC120\uC21C\uC704\n\uC11C\uBC84 \uC810\uAC80,{N},50%,\uC0C1\n\uD654\uBA74 \uC218\uC815,{N},30%,\uD558\n\uC9C4\uCC99 \uC0C1\uD669\uC740 \uC6B0\uC120\uC21C\uC704\uB300\uB85C'),
    @('REAL-07 banks beside the account holder are no persons', '.txt', '\uC608\uAE08\uC8FC: \uC548\uC18C\uB77C, \uAD6D\uBBFC 012345-01-012345\n\uC608\uAE08\uC8FC : \uC11C\uC900\uD638 / \uC2E0\uD55C / 110-012-345678\n\uAD6D\uBBFC\uC740\uD589 \uC218\uC218\uB8CC \uBA74\uC81C, \uC2E0\uD55C \uACE0\uAC1D \uBCC4\uB3C4. \uAD6D\uBBFC \uC5EC\uB7EC\uBD84\uAED8.', '\uC608\uAE08\uC8FC: {N}, \uAD6D\uBBFC {C}\n\uC608\uAE08\uC8FC : {N} / \uC2E0\uD55C / {C}\n\uAD6D\uBBFC\uC740\uD589 \uC218\uC218\uB8CC \uBA74\uC81C, \uC2E0\uD55C \uACE0\uAC1D \uBCC4\uB3C4. \uAD6D\uBBFC \uC5EC\uB7EC\uBD84\uAED8.'),
    @('REAL-07~ in one column', '.csv', '\uC608\uAE08\uC8FC/\uC740\uD589/\uACC4\uC88C\uBC88\uD638,\uBE44\uACE0\n\uC548\uC18C\uB77C/\uC2E0\uD55C/110-012-345678,\uC2E0\uD55C \uC774\uBCA4\uD2B8\n\uB178\uC720\uC9C4/\uAE30\uC5C5/110-012-345679,\uAE30\uC5C5 \uD68C\uC6D0', '\uC608\uAE08\uC8FC/\uC740\uD589/\uACC4\uC88C\uBC88\uD638,\uBE44\uACE0\n{N}/\uC2E0\uD55C/{C},\uC2E0\uD55C \uC774\uBCA4\uD2B8\n{N}/\uAE30\uC5C5/{C},\uAE30\uC5C5 \uD68C\uC6D0'),
    @('REAL-08 titles that nobody listed, grades', '.txt', '\uB2F4\uB2F9\uC790: \uC11C\uC900\uD638 \uCC45\uC784\uC5F0\uAD6C\uC6D0\n\uB2F4\uB2F9\uC790: \uC548\uC18C\uB77C \uD30C\uD2B8\uC7A5\n\uC0C1\uB2F4\uC0AC: \uBB38\uAC00\uC601 \uC784\uC0C1\uC2EC\uB9AC\uC0AC 1\uAE09\n\uB2F4\uB2F9\uC790: \uB178\uC720\uC9C4 \uADF8\uB8F9\uC7A5\n\uB2F4\uB2F9\uC790: \uAC15\uD558\uB298 PM\n\uB2F4\uB2F9\uC790: \uC624\uD0DC\uC591 \uD504\uB85C\n\uC11C\uC900\uD638, \uBB38\uAC00\uC601 \uCC38\uC11D', '\uB2F4\uB2F9\uC790: {N} \uCC45\uC784\uC5F0\uAD6C\uC6D0\n\uB2F4\uB2F9\uC790: {N} \uD30C\uD2B8\uC7A5\n\uC0C1\uB2F4\uC0AC: {N} \uC784\uC0C1\uC2EC\uB9AC\uC0AC 1\uAE09\n\uB2F4\uB2F9\uC790: {N} \uADF8\uB8F9\uC7A5\n\uB2F4\uB2F9\uC790: {N} PM\n\uB2F4\uB2F9\uC790: {N} \uD504\uB85C\n{N}, {N} \uCC38\uC11D'),
    @('REAL-08~ longer ones', '.csv', '\uB2F4\uB2F9\uC790,\uBE44\uACE0\n\uC11C\uC900\uD638 \uC218\uC11D\uC5F0\uAD6C\uC6D0,x\n\uC548\uC18C\uB77C \uB180\uC774\uCE58\uB8CC\uC0AC,x\n\uBB38\uAC00\uC601 \uBCF4\uC721\uC2DC\uC124\uC7A5,x', '\uB2F4\uB2F9\uC790,\uBE44\uACE0\n{N} \uC218\uC11D\uC5F0\uAD6C\uC6D0,x\n{N} \uB180\uC774\uCE58\uB8CC\uC0AC,x\n{N} \uBCF4\uC721\uC2DC\uC124\uC7A5,x'),
    @('REAL-09 other ways to write a label', '.txt', '\uBCF4\uB0B8\uC0AC\uB78C: \uC11C\uC900\uD638\n\uBCF4\uB0B8 \uC0AC\uB78C: \uC548\uC18C\uB77C\n\uBC1C\uC2E0: \uBB38\uAC00\uC601\n\uACE0\uAC1D\uB2D8 \uC131\uD568 : \uB958\uD558\uB9B0\uB2D8\n\uBCF4\uB0B4\uC2DC\uB294 \uBD84 : \uB178\uC720\uC9C4 / \uBC1B\uC73C\uC2DC\uB294 \uBD84 : \uC624\uD0DC\uC591\n\uAC11\uC758 \uB2F4\uB2F9\uC790 : \uD568\uBBFC\uC9C0 \uB300\uB9AC', '\uBCF4\uB0B8\uC0AC\uB78C: {N}\n\uBCF4\uB0B8 \uC0AC\uB78C: {N}\n\uBC1C\uC2E0: {N}\n\uACE0\uAC1D\uB2D8 \uC131\uD568 : {N}\n\uBCF4\uB0B4\uC2DC\uB294 \uBD84 : {N} / \uBC1B\uC73C\uC2DC\uB294 \uBD84 : {N}\n\uAC11\uC758 \uB2F4\uB2F9\uC790 : {N} \uB300\uB9AC'),
    @('REAL-09~ family, party, both in one', '.txt', '\uC544\uBC84\uB2D8 \uC131\uD568: \uC11C\uC900\uD638\n\uC744\uC758 \uC131\uBA85: \uC548\uC18C\uB77C\n\uC784\uB300\uC778\uC758 \uC131\uBA85: \uBB38\uAC00\uC601\n\uC8FC\uBB38\uD558\uC2E0 \uBD84: \uB958\uD558\uB9B0\n\uC5B4\uBA38\uB2C8 \uC774\uB984: \uB178\uC720\uC9C4', '\uC544\uBC84\uB2D8 \uC131\uD568: {N}\n\uC744\uC758 \uC131\uBA85: {N}\n\uC784\uB300\uC778\uC758 \uC131\uBA85: {N}\n\uC8FC\uBB38\uD558\uC2E0 \uBD84: {N}\n\uC5B4\uBA38\uB2C8 \uC774\uB984: {N}'),
    @('REAL-09~ header with a slash', '.csv', '\uB0A0\uC9DC,\uBCF4\uB0B8\uBD84/\uBC1B\uB294\uBD84,\uAE08\uC561\n2030-01-02,\uC11C\uC900\uD638,1000\n2030-01-03,\uC548\uC18C\uB77C,2000', '\uB0A0\uC9DC,\uBCF4\uB0B8\uBD84/\uBC1B\uB294\uBD84,\uAE08\uC561\n2030-01-02,{N},1000\n2030-01-03,{N},2000'),
    @('REAL-10 not: short answers in a conversation', '.txt', '\uC0C1\uB2F4\uC790: \uC694\uC998 \uC5B4\uB5A0\uC138\uC694?\n\uB0B4\uB2F4\uC790: \uC6B0\uC6B8\uD574\uC11C\n\uC0C1\uB2F4\uC790: \uC7A0\uC740 \uC798 \uC8FC\uBB34\uC2DC\uB098\uC694\n\uB0B4\uB2F4\uC790: \uD55C\uC228\n\uC0C1\uB2F4\uC790: \uB124\n\uB0B4\uB2F4\uC790: \uBC30\uACE0\uD30C\uC694\n\uD55C\uC228\uC744 \uC790\uC8FC \uC270\uB2E4.', '\uC0C1\uB2F4\uC790: \uC694\uC998 \uC5B4\uB5A0\uC138\uC694?\n\uB0B4\uB2F4\uC790: \uC6B0\uC6B8\uD574\uC11C\n\uC0C1\uB2F4\uC790: \uC7A0\uC740 \uC798 \uC8FC\uBB34\uC2DC\uB098\uC694\n\uB0B4\uB2F4\uC790: \uD55C\uC228\n\uC0C1\uB2F4\uC790: \uB124\n\uB0B4\uB2F4\uC790: \uBC30\uACE0\uD30C\uC694\n\uD55C\uC228\uC744 \uC790\uC8FC \uC270\uB2E4.'),
    @('REAL-10~ but a full name is one, and a role that is no speaker', '.txt', '\uD559\uC0DD: \uADF8\uB0E5\uC694\n\uD559\uC0DD: \uBD88\uC548\uD574\uC11C\n\uD559\uC0DD: \uB124, \uB9DE\uC544\uC694 \uC815\uB9D0\n\uD559\uC0DD: \uAC15\uD558\uB298\n\uBCF4\uD638\uC790: \uBBFC\uC218', '\uD559\uC0DD: \uADF8\uB0E5\uC694\n\uD559\uC0DD: \uBD88\uC548\uD574\uC11C\n\uD559\uC0DD: \uB124, \uB9DE\uC544\uC694 \uC815\uB9D0\n\uD559\uC0DD: {N}\n\uBCF4\uD638\uC790: {N}'),
    @('REAL-11 commas inside brackets, the bracket around the field', '.txt', '\uD559\uC0DD\uBA85: \uAC15\uB3C4\uC724 (\uC9112, \uD55C\uBE5B\uC911\uD559\uAD50)\n\uACC4\uC88C(\uC2E0\uD55C\uC740\uD589 110-012-345678, \uC608\uAE08\uC8FC: \uD558\uC608\uB9B0)\uB85C \uC9C0\uAE09\uD55C\uB2E4.\n\uC608\uAE08\uC8FC: \uB178\uC720\uC9C4 (\uAE30\uC5C5 012-345678-01-234)', '\uD559\uC0DD\uBA85: {N}\n\uACC4\uC88C(\uC2E0\uD55C\uC740\uD589 {C}, \uC608\uAE08\uC8FC: {N})\uB85C \uC9C0\uAE09\uD55C\uB2E4.\n\uC608\uAE08\uC8FC: {N} (\uAE30\uC5C5 {C})'),
    @('REAL-11~ in a cell', '.csv', '\uC131\uBA85,\uBE44\uACE0\n"\uC784\uB3C4\uD604 (\uB0A8, 35\uC138)",x\n\uC724\uBCF4\uB77C [\uC2E0\uADDC],x', '\uC131\uBA85,\uBE44\uACE0\n"{N}",x\n{N},x'),
    @('DOC2-01 names of several words in a strong field', '.csv', '\uC131\uBA85,\uBE44\uACE0\n\uC751\uC6B0\uC60C \uD2F0 \uD750\uC5C9,\uCA50 \uBC18 \uB0A8 \uACB0\uC11D\n\uCA50 \uBC18 \uB0A8,\uC751\uC6B0\uC60C \uD2F0 \uD750\uC5C9 \uC9C0\uAC01\n\uC81C\uC784\uC2A4 \uBE0C\uB77C\uC6B4,\uC81C\uC784\uC2A4\uBE0C\uB77C\uC6B4\uACFC \uC0C1\uB2F4\nMaria Garcia,MARIA  GARCIA \uBA74\uB2F4', '\uC131\uBA85,\uBE44\uACE0\n{N},{N} \uACB0\uC11D\n{N},{N} \uC9C0\uAC01\n{N},{N}\uACFC \uC0C1\uB2F4\n{N},{N} \uBA74\uB2F4'),
    @('C-15 one word that begins with no surname: only with something behind it', '.txt', '\uC131\uBA85: \uC0E4\uC624\uBC0D\n\uC0E4\uC624\uBC0D\uC740 \uACB0\uC11D. \uC0E4\uC624\uBC0D \uD559\uC0DD, \uC0E4\uC624\uBC0D \uBCF6\uC74C', '\uC131\uBA85: {N}\n{N}\uC740 \uACB0\uC11D. {N} \uD559\uC0DD, \uC0E4\uC624\uBC0D \uBCF6\uC74C'),
    @('PN-12 not remembered: titles, departments, times', '.csv', '\uC774\uB984,\uBE44\uACE0\n\uC601\uC5C5\uBD80,\uC601\uC5C5\uBD80 \uD68C\uC758\n\uB0B4\uC77C,\uB0B4\uC77C\uC740 \uD734\uBB34\n\uC9C0\uC810\uC7A5 \uB300\uB9AC,\uC9C0\uC810\uC7A5 \uB300\uB9AC \uD68C\uC758\n\uAE40\uD558\uB298,x', '\uC774\uB984,\uBE44\uACE0\n{N},\uC601\uC5C5\uBD80 \uD68C\uC758\n{N},\uB0B4\uC77C\uC740 \uD734\uBB34\n{N},\uC9C0\uC810\uC7A5 \uB300\uB9AC \uD68C\uC758\n{N},x'),
    @('C-01 words like "done" in a number column', '.csv', '\uC131\uBA85,\uC5F0\uB77D\uCC98\n\uD64D\uAE38\uB3D9,1001234567\n\uAE40\uC601\uD76C,\uD655\uC778\n\uBC15\uCCA0\uC218,1001234569', '\uC131\uBA85,\uC5F0\uB77D\uCC98\n{N},{P}\n{N},\uD655\uC778\n{N},{P}'),
    @('C-01~ "card" in an account column, two words in a row', '.csv', '\uC131\uBA85,\uD658\uBD88\uACC4\uC88C,\uC0C1\uD0DC\n\uD64D\uAE38\uB3D9,110-234-567892,\uD655\uC778\n\uAE40\uC601\uD76C,\uCE74\uB4DC,\uC644\uB8CC\n\uBC15\uCCA0\uC218,110-234-567893,\uC644\uB8CC', '\uC131\uBA85,\uD658\uBD88\uACC4\uC88C,\uC0C1\uD0DC\n{N},{C},\uD655\uC778\n{N},\uCE74\uB4DC,\uC644\uB8CC\n{N},{C},\uC644\uB8CC'),
    @('C-03 a subtotal with two label words', '.csv', '\uC131\uBA85,\uBD80\uC11C,\uAE08\uC561\n\uD64D\uAE38\uB3D9,\uC601\uC5C5,1\n\uC18C\uACC4,\uC778\uC6D0,1\n\uAE40\uC601\uD76C,\uCD1D\uBB34,2\n\uBC15\uCCA0\uC218,\uCD1D\uBB34,3\n\uD569\uACC4,\uC778\uC6D0,3', '\uC131\uBA85,\uBD80\uC11C,\uAE08\uC561\n{N},\uC601\uC5C5,1\n\uC18C\uACC4,\uC778\uC6D0,1\n{N},\uCD1D\uBB34,2\n{N},\uCD1D\uBB34,3\n\uD569\uACC4,\uC778\uC6D0,3'),
    @('C-03~ in front of the name column', '.csv', '\uBC88\uD638,\uC131\uBA85,\uAE08\uC561\n1,\uD64D\uAE38\uB3D9,1\n1\uC6D4 \uC18C\uACC4,,1\n2,\uAE40\uC601\uD76C,2\n\uCD1D\uACC4,2\uBA85,3', '\uBC88\uD638,\uC131\uBA85,\uAE08\uC561\n1,{N},1\n1\uC6D4 \uC18C\uACC4,,1\n2,{N},2\n\uCD1D\uACC4,2\uBA85,3'),
    @('C-04 a form: unknown labels below, a foreign name', '.csv', '\uC131\uBA85,\uD31C \uD2F0 \uD750\uC5C9\n\uC9C0\uC6D0\uBD84\uC57C,\uC601\uC5C5 \uAD00\uB9AC\n\uC131\uC7A5\uACFC\uC815,\uC2DC\uACE8\uC5D0\uC11C \uC790\uB78C\n\uC7A5\uB798\uD76C\uB9DD,\uAD50\uC0AC\n\uC704 \uD31C \uD2F0 \uD750\uC5C9\uC740 \uC131\uC2E4\uD788 \uC784\uD568', '\uC131\uBA85,{N}\n\uC9C0\uC6D0\uBD84\uC57C,\uC601\uC5C5 \uAD00\uB9AC\n\uC131\uC7A5\uACFC\uC815,\uC2DC\uACE8\uC5D0\uC11C \uC790\uB78C\n\uC7A5\uB798\uD76C\uB9DD,\uAD50\uC0AC\n\uC704 {N}\uC740 \uC131\uC2E4\uD788 \uC784\uD568'),
    @('C-04~ words nobody listed, then a known one', '.md', '| \uC131\uBA85 | \uC724\uBCF4\uB77C |\n|---|---|\n| \uC774\uC6A9\uAD8C\uD55C \uC2E0\uCCAD\uBC94\uC704 | \uC804\uCCB4 |\n| \uC5F0\uB77D\uCC98 | 010-0123-4567 |\n\n\uBCF8\uC778 \uC724\uBCF4\uB77C\uB294 \uC2E0\uCCAD\uD568', '| \uC131\uBA85 | {N} |\n|---|---|\n| \uC774\uC6A9\uAD8C\uD55C \uC2E0\uCCAD\uBC94\uC704 | \uC804\uCCB4 |\n| \uC5F0\uB77D\uCC98 | {P} |\n\n\uBCF8\uC778 {N}\uB294 \uC2E0\uCCAD\uD568'),
    @('C-05 foreign names beside a header with the shape of a name', '.csv', '\uC131\uBA85,\uC774\uC218\uACFC\uBAA9\n\uC751\uC6B0\uC60C\uD2F0\uB780,\uC218\uD559\n\uCA50\uBC18\uB0A8,\uAD6D\uC5B4\n\uBC14\uD2B8\uBC14\uC57C\uB974,\uCCB4\uC721', '\uC131\uBA85,\uC774\uC218\uACFC\uBAA9\n{N},\uC218\uD559\n{N},\uAD6D\uC5B4\n{N},\uCCB4\uC721'),
    @('C-05~ Latin names', '.csv', '\uC131\uBA85,\uC0AC\uC6D0\uB4F1\uAE09,\uC5F0\uB77D\uCC98\nNguyen,A,010-0123-4567\nTran,B,010-0123-4568\nBatbayar,A,010-0123-4569', '\uC131\uBA85,\uC0AC\uC6D0\uB4F1\uAE09,\uC5F0\uB77D\uCC98\n{N},A,{P}\n{N},B,{P}\n{N},A,{P}'),
    @('C-06 a bank in the row, the heading of the account unknown', '.csv', '\uC131\uBA85,\uC740\uD589\uBA85,\uC9C0\uAE09\uCC98 \uBC88\uD638\n\uD64D\uAE38\uB3D9,\uAD6D\uBBFC\uC740\uD589,333-01-0456789\n\uAE40\uC601\uD76C,\uC2E0\uD55C,110-234-567890', '\uC131\uBA85,\uC740\uD589\uBA85,\uC9C0\uAE09\uCC98 \uBC88\uD638\n{N},\uAD6D\uBBFC\uC740\uD589,{C}\n{N},\uC2E0\uD55C,{C}'),
    @('C-06~ official words', '.csv', '\uC131\uBA85,\uD658\uAE09\uACC4\uC88C,\uC9C0\uAE09\uACC4\uC88C,\uACC4\uC88C\uC815\uBCF4\n\uD64D\uAE38\uB3D9,110234567890,110234567891,110234567892', '\uC131\uBA85,\uD658\uAE09\uACC4\uC88C,\uC9C0\uAE09\uACC4\uC88C,\uACC4\uC88C\uC815\uBCF4\n{N},{C},{C},{C}'),
    @('C-07 the official name of the business number', '.csv', '\uC0C1\uD638,\uC0AC\uC5C5\uC790\uB4F1\uB85D\uBC88\uD638\n\uAC00\uB098\uC0C1\uC0AC,0500100017\n\uB2E4\uB77C\uC0C1\uC0AC,700200041', '\uC0C1\uD638,\uC0AC\uC5C5\uC790\uB4F1\uB85D\uBC88\uD638\n\uAC00\uB098\uC0C1\uC0AC,{B}\n\uB2E4\uB77C\uC0C1\uC0AC,{B}'),
    @('C-11 another table below the list', '.csv', '\uC131\uBA85,\uC18C\uC18D,\uC11C\uBA85\n\uD64D\uAE38\uB3D9,\uC601\uC5C5,\n\uAE40\uC601\uD76C,\uCD1D\uBB34,\n\n\uBB3C\uD488\uBA85,\uADDC\uACA9,\uC218\uB7C9\n\uC774\uB3D9\uC2DD\uC120\uBC18,\uB300,3\n\uC815\uC218\uAE30,\uC18C,1\n\n\uC704\uC640 \uAC19\uC774 \uC2E0\uCCAD\uD569\uB2C8\uB2E4.', '\uC131\uBA85,\uC18C\uC18D,\uC11C\uBA85\n{N},\uC601\uC5C5,\n{N},\uCD1D\uBB34,\n\n\uBB3C\uD488\uBA85,\uADDC\uACA9,\uC218\uB7C9\n\uC774\uB3D9\uC2DD\uC120\uBC18,\uB300,3\n\uC815\uC218\uAE30,\uC18C,1\n\n\uC704\uC640 \uAC19\uC774 \uC2E0\uCCAD\uD569\uB2C8\uB2E4.'),
    @('C-11~ a header of which one word is known; the subjects are no names', '.csv', '\uC131\uBA85,\uBC18\n\uD64D\uAE38\uB3D9,1\n\uAE40\uC601\uD76C,2\n\n\uC218\uAC15\uACFC\uBAA9\uBA85,\uBE44\uC6A9\n\uC815\uC218\uB860,3\n\uC774\uC0B0\uC218\uD559,4\n\uC774\uC0B0\uC218\uD559\uACFC \uC815\uC218\uB860\uC740 \uC2DC\uD5D8\uC774 \uC788\uC2B5\uB2C8\uB2E4.', '\uC131\uBA85,\uBC18\n{N},1\n{N},2\n\n\uC218\uAC15\uACFC\uBAA9\uBA85,\uBE44\uC6A9\n\uC815\uC218\uB860,3\n\uC774\uC0B0\uC218\uD559,4\n\uC774\uC0B0\uC218\uD559\uACFC \uC815\uC218\uB860\uC740 \uC2DC\uD5D8\uC774 \uC788\uC2B5\uB2C8\uB2E4.'),
    @('C-11~ the list goes on behind an empty row, a remark in between', '.csv', '\uC131\uBA85,\uC18C\uC18D\n\uD64D\uAE38\uB3D9,\uC601\uC5C5\n\n\uAE40\uC601\uD76C,\uCD1D\uBB34\n\u203B \uC544\uB798\uB294 2\uC6D4\uC5D0 \uC0C8\uB85C \uC628 \uC0AC\uB78C\uC785\uB2C8\uB2E4.,\n\uBC15\uCCA0\uC218,\uCD1D\uBB34', '\uC131\uBA85,\uC18C\uC18D\n{N},\uC601\uC5C5\n\n{N},\uCD1D\uBB34\n\u203B \uC544\uB798\uB294 2\uC6D4\uC5D0 \uC0C8\uB85C \uC628 \uC0AC\uB78C\uC785\uB2C8\uB2E4.,\n{N},\uCD1D\uBB34'),
    @('C-13 family and purpose in front of a phone word', '.csv', '\uD559\uC0DD\uBA85,\uBD80\uBAA8\uB2D8 \uC5F0\uB77D\uCC98,\uC5B4\uBA38\uB2C8 \uC5F0\uB77D\uCC98,\uC5C5\uBB34\uC6A9 \uD734\uB300\uD3F0,\uC5F0\uB77D \uAC00\uB2A5 \uBC88\uD638\n\uD64D\uAE38\uB3D9,1002345672,1002345673,1002345674,1002345675', '\uD559\uC0DD\uBA85,\uBD80\uBAA8\uB2D8 \uC5F0\uB77D\uCC98,\uC5B4\uBA38\uB2C8 \uC5F0\uB77D\uCC98,\uC5C5\uBB34\uC6A9 \uD734\uB300\uD3F0,\uC5F0\uB77D \uAC00\uB2A5 \uBC88\uD638\n{N},{P},{P},{P},{P}'),
    @('C-13~ in a line', '.txt', '\uBD80\uBAA8\uB2D8 \uC131\uD568: \uC11C\uC900\uD638\n\uC544\uBC84\uC9C0 \uD734\uB300\uD3F0: 010-0123-4567\n\uC870\uBD80 \uC8FC\uC18C: \uC5C6\uB294\uC2DC 7', '\uBD80\uBAA8\uB2D8 \uC131\uD568: {N}\n\uC544\uBC84\uC9C0 \uD734\uB300\uD3F0: {P}\n\uC870\uBD80 \uC8FC\uC18C: {A}'),
    @('C-14 two labels in one header', '.csv', '\uC131\uBA85 \uBC0F \uC5F0\uB77D\uCC98,\uBE44\uACE0\n\uC724\uBCF4\uB77C 010-0123-4567,x\n\uC11C\uC9C0\uD6C8 010-0123-4568,x', '\uC131\uBA85 \uBC0F \uC5F0\uB77D\uCC98,\uBE44\uACE0\n{N} {P},x\n{N} {P},x'),
    @('C-14~ one below the other', '.csv', '"\uC131\uBA85\n\uC0DD\uB144\uC6D4\uC77C","\uC131\uBA85\n\uC5F0\uB77D\uCC98"\n"\uD64D\uAE38\uB3D9\n300101","\uAE40\uC601\uD76C\n01001234567"\n"\uC11C\uC9C0\uD6C8\n300102","\uBC15\uCCA0\uC218\n01001234568"', '"\uC131\uBA85\n\uC0DD\uB144\uC6D4\uC77C","\uC131\uBA85\n\uC5F0\uB77D\uCC98"\n"{N}\n{N}","{N}\n{P}"\n"{N}\n{N}","{N}\n{P}"'),
    @('C-16 an identity number in two cells', '.csv', '\uC131\uBA85,\uC8FC\uBBFC\uB4F1\uB85D\uBC88\uD638,\uC8FC\uBBFC\uB4F1\uB85D\uBC88\uD638\n\uD64D\uAE38\uB3D9,370115,3234564\n\uC724\uBCF4\uB77C,300102,3234567', '\uC131\uBA85,\uC8FC\uBBFC\uB4F1\uB85D\uBC88\uD638,\uC8FC\uBBFC\uB4F1\uB85D\uBC88\uD638\n{N},{R},{R}\n{N},{R},{R}'),
    @('C-18 an empty list: headings stay', '.csv', '\uC131\uBA85,\uC18C\uC18D\uACFC\uC815,\uCD9C\uC11D\uCCB4\uD06C\n,,\n,,', '\uC131\uBA85,\uC18C\uC18D\uACFC\uC815,\uCD9C\uC11D\uCCB4\uD06C\n,,\n,,'),
    @('S2-4 decomposed Korean', '.txt', '\u1109\u1165\u11BC\u1106\u1167\u11BC: \u1112\u1169\u11BC\u1100\u1175\u11AF\u1103\u1169\u11BC\n\u1112\u1169\u11BC\u1100\u1175\u11AF\u1103\u1169\u11BC \u110E\u1161\u11B7\u1109\u1165\u11A8', '\uC131\uBA85: {N}\n{N} \uCC38\uC11D'),
    @('S2-7 characters without width', '.txt', '\uC804\uD654 010-\u200B0123-\u200B4567, 010\u00AD-0123-4569\n\uC8FC\uBBFC 370115\u200B-\u200B3234564\n\uC774\uBA54\uC77C student.test\u200B{at}example.com\n\uC131\u200B\uBA85: \uD64D\uAE38\uB3D9', '\uC804\uD654 {P}, {P}\n\uC8FC\uBBFC {R}\n\uC774\uBA54\uC77C {E}\n\uC131\uBA85: {N}'),
    @('S2-8 HTML in markdown', '.md', '\uC131\uBA85:&nbsp;\uBC15\uC11C\uC5F0<br>\n\uC131\uBA85: \uC724\uBCF4\uB77C<br/>\uC5F0\uB77D\uCC98: 010-0123-4567<br>\n<b>\uC131\uBA85</b>: <i>\uC11C\uC9C0\uD6C8</i>', '\uC131\uBA85:&nbsp;{N}<br>\n\uC131\uBA85: {N}<br/>\uC5F0\uB77D\uCC98: {P}<br>\n<b>\uC131\uBA85</b>: <i>{N}</i>'),
    @('S2-9 a tag inside a name', '.md', '\uC131\uBA85: \uBC15\uC11C\uC5F0\n<b>\uBC15</b>\uC11C\uC5F0 \uC0C1\uB2F4, **\uBC15**\uC11C\uC5F0 \uD655\uC778', '\uC131\uBA85: {N}\n<b>{N} \uC0C1\uB2F4, **{N} \uD655\uC778'),
    @('PN-13 lists of roles', '.txt', '\uCC38\uC11D: \uAC15\uD558\uB298, \uC724\uBCF4\uB77C(\uC601\uC5C5), \uCD5C\uBC14\uB2E4 \uACFC\uC7A5\n\uBD88\uCC38: \uC11C\uC900\uD638\u00B7\uC548\uC18C\uB77C\n\uC785\uD68C\uC778: \uBB38\uAC00\uC601\n\uD1B5\uC5ED: \uB958\uD558\uB9B0\n\uCD9C\uC11D \uC704\uC6D0: \uB178\uC720\uC9C4, \uC624\uD0DC\uC591\n\uC628 \uC0AC\uB78C: \uD568\uBBFC\uC9C0', '\uCC38\uC11D: {N}, {N}(\uC601\uC5C5), {N} \uACFC\uC7A5\n\uBD88\uCC38: {N}\u00B7{N}\n\uC785\uD68C\uC778: {N}\n\uD1B5\uC5ED: {N}\n\uCD9C\uC11D \uC704\uC6D0: {N}, {N}\n\uC628 \uC0AC\uB78C: {N}'),
    @('PN-13 without a colon', '.txt', '\uB9E4\uB3C4\uC778 \uD64D\uAE38\uB3D9 (\uC11C\uBA85)\n\uB9E4\uC218\uC778   \uAE40 \uC601 \uD76C (\uC778)\n1. \uCC44\uBB34\uC790 \uBC15\uCCA0\uC218\n\uAC11 \uC724\uBCF4\uB77C (\uC778)\n\uD1B5\uC5ED \uC11C\uC900\uD638 \uACFC\uC7A5\n\uD64D\uAE38\uB3D9 \uC678 1\uBA85', '\uB9E4\uB3C4\uC778 {N} (\uC11C\uBA85)\n\uB9E4\uC218\uC778   {N} (\uC778)\n1. \uCC44\uBB34\uC790 {N}\n\uAC11 {N} (\uC778)\n\uD1B5\uC5ED {N} \uACFC\uC7A5\n{N} \uC678 1\uBA85'),
    @('PN-13 not: sentences and headings that begin with a role', '.txt', '\uD559\uC0DD \uC9C0\uB3C4 \uACC4\uD68D\n\uACE0\uAC1D \uBB38\uC758\uAC00 \uB9CE\uC544 \uC815\uB9AC\uD568\n\uC784\uCC28\uC778 \uBD80\uB2F4\uC73C\uB85C \uD55C\uB2E4\n\uD68C\uC6D0 \uC804\uC6A9\n\uB2F4\uB2F9 \uACF5\uBB34\uC6D0\uC774 \uD655\uC778', '\uD559\uC0DD \uC9C0\uB3C4 \uACC4\uD68D\n\uACE0\uAC1D \uBB38\uC758\uAC00 \uB9CE\uC544 \uC815\uB9AC\uD568\n\uC784\uCC28\uC778 \uBD80\uB2F4\uC73C\uB85C \uD55C\uB2E4\n\uD68C\uC6D0 \uC804\uC6A9\n\uB2F4\uB2F9 \uACF5\uBB34\uC6D0\uC774 \uD655\uC778'),
    @('PN-21 rare surnames', '.csv', '\uB2F4\uB2F9\uC790,\uBA54\uBAA8\n\uAD89\uD558\uB298,x\n\uBE59\uAC00\uC628,x\n\uD0DC\uC9C0\uC6D0,\uD0DC\uC9C0\uC6D0 \uD559\uC0DD\n\uBC94\uB098\uB798,\uBC94\uB098\uB798 \uD655\uC778 \uD544\uC694\n\uB9DD\uC808\uD558\uB298,x', '\uB2F4\uB2F9\uC790,\uBA54\uBAA8\n{N},x\n{N},x\n{N},{N} \uD559\uC0DD\n{N},\uBC94\uB098\uB798 \uD655\uC778 \uD544\uC694\n{N},x'),
    @('PN-21 not: words that begin like a rare surname', '.csv', '\uB2F4\uB2F9\uC790,\uBA54\uBAA8\n\uB300\uB9AC\uC810,x\n\uC601\uC5C5\uD300,x\n\uC0C1\uB2F4\uC2E4,x\n\uC57C\uAC04\uBC18,x\n\uD574\uB2F9\uC790,x\n\uB2F4\uB2F9: \uBB34\uB8CC \uC0C1\uB2F4,x', '\uB2F4\uB2F9\uC790,\uBA54\uBAA8\n\uB300\uB9AC\uC810,x\n\uC601\uC5C5\uD300,x\n\uC0C1\uB2F4\uC2E4,x\n\uC57C\uAC04\uBC18,x\n\uD574\uB2F9\uC790,x\n\uB2F4\uB2F9: \uBB34\uB8CC \uC0C1\uB2F4,x'),
    @('RW-03 PN-24 headings that contain a word for an account', '.csv', '\uC131\uBA85,\uAD00\uB9AC\uBE44 \uC790\uB3D9\uC774\uCCB4 \uACC4\uC88C,\uD658\uBD88\uBC1B\uC744 \uACC4\uC88C\uBC88\uD638,\uBCF8\uC778 \uBA85\uC758 \uACC4\uC88C,\uACC4\uC88C\uBC88\uD638\uB97C \uC801\uC5B4 \uC8FC\uC138\uC694\n\uD64D\uAE38\uB3D9,100-123-456780,100-123-456781,100-123-456782,100-123-456783', '\uC131\uBA85,\uAD00\uB9AC\uBE44 \uC790\uB3D9\uC774\uCCB4 \uACC4\uC88C,\uD658\uBD88\uBC1B\uC744 \uACC4\uC88C\uBC88\uD638,\uBCF8\uC778 \uBA85\uC758 \uACC4\uC88C,\uACC4\uC88C\uBC88\uD638\uB97C \uC801\uC5B4 \uC8FC\uC138\uC694\n{N},{C},{C},{C},{C}'),
    @('RW-03~ in a form', '.md', '| \uBCF4\uC99D\uAE08 \uBC18\uD658 \uACC4\uC88C | 100-123-456780 |\n|---|---|\n| \uB0A9\uBD80\uACC4\uC88C | 100-123-456781 |', '| \uBCF4\uC99D\uAE08 \uBC18\uD658 \uACC4\uC88C | {C} |\n|---|---|\n| \uB0A9\uBD80\uACC4\uC88C | {C} |'),
    @('RW-07 PN-24 headings that contain a word for a phone, and questions', '.csv', '\uC804\uD654\uBC88\uD638\uB97C \uC801\uC5B4 \uC8FC\uC138\uC694,\uAE34\uAE09\uC5F0\uB77D\uB9DD,\uD6C4\uC6D0\uC790 \uC5F0\uB77D\uCC98,\uC5F0\uB77D \uBC1B\uC73C\uC2E4 \uBC88\uD638,\uC131\uD568\uC744 \uC785\uB825\uD574 \uC8FC\uC138\uC694,\uC8FC\uC18C\uB97C \uC801\uC5B4 \uC8FC\uC138\uC694\n1003338899,1003338898,1003338897,1003338896,\uC751\uC6B0\uC60C \uD2F0 \uB780,\uC5C6\uB294\uC2DC', '\uC804\uD654\uBC88\uD638\uB97C \uC801\uC5B4 \uC8FC\uC138\uC694,\uAE34\uAE09\uC5F0\uB77D\uB9DD,\uD6C4\uC6D0\uC790 \uC5F0\uB77D\uCC98,\uC5F0\uB77D \uBC1B\uC73C\uC2E4 \uBC88\uD638,\uC131\uD568\uC744 \uC785\uB825\uD574 \uC8FC\uC138\uC694,\uC8FC\uC18C\uB97C \uC801\uC5B4 \uC8FC\uC138\uC694\n{P},{P},{P},{P},{N},{A}'),
    @('PN-24 not: other numbers and shapes that do not fit', '.csv', '\uACC4\uC88C \uAC70\uB798\uBC88\uD638,\uC804\uD654 \uC0C1\uB2F4 \uAC74\uC218,\uD1B5\uC7A5 \uC7AC\uACE0 \uC218\uB7C9\n1003338899,1003338898,123456', '\uACC4\uC88C \uAC70\uB798\uBC88\uD638,\uC804\uD654 \uC0C1\uB2F4 \uAC74\uC218,\uD1B5\uC7A5 \uC7AC\uACE0 \uC218\uB7C9\n1003338899,1003338898,123456'),
    @('RW-06 PR-04 bar codes', '.csv', '\uC0C1\uD488,\uBC14\uCF54\uB4DC,\uBE44\uACE0\n\uACFC\uC790,8801111123456,\uBC14\uCF54\uB4DC 8801234567893\n\uC6B0\uC720,8801062123457,\uC0C1\uD488\uCF54\uB4DC: 8801118250011', '\uC0C1\uD488,\uBC14\uCF54\uB4DC,\uBE44\uACE0\n\uACFC\uC790,8801111123456,\uBC14\uCF54\uB4DC 8801234567893\n\uC6B0\uC720,8801062123457,\uC0C1\uD488\uCF54\uB4DC: 8801118250011'),
    @('RW-06~ the same digits without the word, and an identity number that is one', '.txt', '\uBC88\uD638 8801111123456\n\uBC14\uCF54\uB4DC \uD655\uC778 \uD6C4 \uC8FC\uBBFC\uBC88\uD638 3701153234564', '\uBC88\uD638 {R}\n\uBC14\uCF54\uB4DC \uD655\uC778 \uD6C4 \uC8FC\uBBFC\uBC88\uD638 {R}'),
    @('RW-09 the words in front of the next label stay', '.txt', '\uBCF4\uD638\uC790 \uC131\uBA85: \uB3C4\uC720\uC9C4 (\uC11C\uBA85)      \uD559\uC0DD\uACFC\uC758 \uAD00\uACC4: \uBAA8\n\uC131\uBA85: \uB3C4\uC720\uC9C4 (\uC778)    \uC2E0\uCCAD \uACFC\uC815: \uC5D1\uC140 \uAE30\uCD08', '\uBCF4\uD638\uC790 \uC131\uBA85: {N}      \uD559\uC0DD\uACFC\uC758 \uAD00\uACC4: \uBAA8\n\uC131\uBA85: {N}    \uC2E0\uCCAD \uACFC\uC815: \uC5D1\uC140 \uAE30\uCD08'),
    @('RW-10 empty flats', '.csv', '\uD638\uC218,\uC138\uB300\uC8FC,\uBE44\uACE0\n101,\uD64D\uAE38\uB3D9,x\n202,\uACF5\uC2E4,x\n203,\uACF5\uAC00,x\n204,\uBBF8\uC785\uC8FC,x\n205,\uACF5\uD558\uB298,x', '\uD638\uC218,\uC138\uB300\uC8FC,\uBE44\uACE0\n101,{N},x\n202,\uACF5\uC2E4,x\n203,\uACF5\uAC00,x\n204,\uBBF8\uC785\uC8FC,x\n205,{N},x'),
    @('U-04 a heading with the shape of a name', '.md', '| \uB2F4\uB2F9(\uACBD\uC720) | \uC120\uACB0 | \uD1B5\uACFC \uAC8C\uC774\uD2B8 |\n|---|---|---|\n| QA | R1 | 3\uC6D4 |\n\n\uC120\uACB0 \uC791\uC5C5\uACFC \uAE30\uD55C\uC744 \uD655\uC778', '| \uB2F4\uB2F9(\uACBD\uC720) | \uC120\uACB0 | \uD1B5\uACFC \uAC8C\uC774\uD2B8 |\n|---|---|---|\n| QA | R1 | 3\uC6D4 |\n\n\uC120\uACB0 \uC791\uC5C5\uACFC \uAE30\uD55C\uC744 \uD655\uC778'),
    @('U-04~ a word nobody listed', '.csv', '\uB2F4\uB2F9,\uC804\uAC74,\uC644\uB8CC \uAE30\uC900\nQA,R1,3\uC6D4\n\uAE30\uD68D,R2,4\uC6D4\n\uC804\uAC74 \uD655\uC778', '\uB2F4\uB2F9,\uC804\uAC74,\uC644\uB8CC \uAE30\uC900\nQA,R1,3\uC6D4\n\uAE30\uD68D,R2,4\uC6D4\n\uC804\uAC74 \uD655\uC778'),
    @('PN-13 every address label without a colon, with blanks and with a role in front', '.txt', '\uD604 \uAC70\uC8FC\uC9C0 \uC5C6\uB294\uAD11\uC5ED\uC2DC \uC11C\uAD6C \uC194\uBC14\uB78C\uB85C 6120, 7\uB3D9 1103\uD638\n\uAC70\uC8FC\uC9C0  \uC5C6\uB294\uC2DC \uAC00\uC9DC\uB85C 1\n\uAC70 \uC18C \uC5C6\uB294\uC2DC \uAC00\uC9DC\uB85C 2\n\uC18C\uC7AC\uC9C0 \uC5C6\uB294\uC2DC \uAC00\uC9DC\uB85C 3\n\uADFC\uBB34 \uC7A5\uC18C \uC5C6\uB294\uC2DC \uAC00\uC9DC\uB85C 4\n\uC1A1\uB2EC\uC7A5\uC18C \uC5C6\uB294\uC2DC \uAC00\uC9DC\uB85C 5\n\uC219\uC18C \uC5C6\uB294\uC2DC \uAC00\uC9DC\uB85C 6\n\uC8FC    \uC18C   \uC5C6\uB294\uC2DC \uAC00\uC9DC\uB85C 7\n\uC2E0\uCCAD\uC778 \uC8FC\uC18C \uC5C6\uB294\uC2DC \uAC00\uC9DC\uB85C 8\n\uC219\uC18C \uC608\uC57D\uC740 3\uC77C \uC804\uAE4C\uC9C0\n\uADFC\uBB34\uC7A5\uC18C \uBCC0\uACBD \uC2DC \uC54C\uB9B4 \uAC83', '\uD604 \uAC70\uC8FC\uC9C0 {A}\n\uAC70\uC8FC\uC9C0  {A}\n\uAC70 \uC18C {A}\n\uC18C\uC7AC\uC9C0 {A}\n\uADFC\uBB34 \uC7A5\uC18C {A}\n\uC1A1\uB2EC\uC7A5\uC18C {A}\n\uC219\uC18C {A}\n\uC8FC    \uC18C   {A}\n\uC2E0\uCCAD\uC778 \uC8FC\uC18C {A}\n\uC219\uC18C \uC608\uC57D\uC740 3\uC77C \uC804\uAE4C\uC9C0\n\uADFC\uBB34\uC7A5\uC18C \uBCC0\uACBD \uC2DC \uC54C\uB9B4 \uAC83'),
    @('PN-13 roles and name labels of several words without a colon', '.txt', '\uBCF4\uB0B8 \uC0AC\uB78C \uD558\uC774\uC548\n\uC784\uCC28\uC778 \uC131\uBA85 \uD64D\uAE38\uB3D9\n\uCD9C\uC11D \uC704\uC6D0 \uB178\uC720\uC9C4, \uC624\uD0DC\uC591\n\uACE0\uAC1D\uB2D8 \uC131\uD568  \uB958\uD558\uB9B0\uB2D8', '\uBCF4\uB0B8 \uC0AC\uB78C {N}\n\uC784\uCC28\uC778 \uC131\uBA85 {N}\n\uCD9C\uC11D \uC704\uC6D0 {N}, {N}\n\uACE0\uAC1D\uB2D8 \uC131\uD568  {N}\uB2D8'),
    @('PN-13 addresses', '.txt', '\uAC70\uC18C: \uC5C6\uB294\uC2DC \uAC00\uC9DC\uB85C 12\n\uC1A1\uB2EC\uC7A5\uC18C : \uC5C6\uB294\uC2DC 3\n\uD604 \uAC70\uC8FC\uC9C0: \uC5C6\uB294\uC2DC 4\n\uC8FC\uC18C \uC5C6\uB294\uC2DC \uAC00\uC9DC\uB85C 15\n\uC8FC\uC18C \uBCC0\uACBD\uC740 3\uC77C \uC548\uC5D0 \uC54C\uB9B4 \uAC83', '\uAC70\uC18C: {A}\n\uC1A1\uB2EC\uC7A5\uC18C : {A}\n\uD604 \uAC70\uC8FC\uC9C0: {A}\n\uC8FC\uC18C {A}\n\uC8FC\uC18C \uBCC0\uACBD\uC740 3\uC77C \uC548\uC5D0 \uC54C\uB9B4 \uAC83'),
    @('PN-16 labels of a tax invoice and a pay slip', '.csv', '\uC131\uBA85(\uB300\uD45C\uC790),\uB958\uC9C4\uC11D,\uC131\uBA85,\uBCC0\uC0C1\uC6B1\n\uC5C5\uD0DC,\uB3C4\uC18C\uB9E4,\uC885\uBAA9,\uC804\uC0B0\n\uC8FC\uC5C5\uC885,\uC81C\uC870,\uBD80\uC5C5\uC885,\n\n\uC131\uBA85,\uCD94\uC131\uD6C8,\uC0AC\uBC88,A001\n\uC9C0\uAE09\uC77C,2030-12-25,\uC9C1\uAE09,\uB300\uB9AC\n\uC5F0\uCC28\uC77C,3,,\n\uCD94\uC131\uD6C8\uB2D8 \uC9C0\uAE09\uC77C', '\uC131\uBA85(\uB300\uD45C\uC790),{N},\uC131\uBA85,{N}\n\uC5C5\uD0DC,\uB3C4\uC18C\uB9E4,\uC885\uBAA9,\uC804\uC0B0\n\uC8FC\uC5C5\uC885,\uC81C\uC870,\uBD80\uC5C5\uC885,\n\n\uC131\uBA85,{N},\uC0AC\uBC88,A001\n\uC9C0\uAE09\uC77C,2030-12-25,\uC9C1\uAE09,\uB300\uB9AC\n\uC5F0\uCC28\uC77C,3,,\n{N}\uB2D8 \uC9C0\uAE09\uC77C'),
    @('PN-17 a form row is no header although two of its labels are known', '.csv', '\uC218\uC2E0,\uB204\uB9AC\uD14C\uD06C \uBCC0\uC0C1\uC6B1 \uACFC\uC7A5\uB2D8 \uADC0\uD558,\uC8FC\uC18C,\uC5C6\uB294\uC2DC \uAC00\uC9DC\uB85C 100\n\uC804\uACB0,\uC124\uC544\uB984 \uC8FC\uC784,\uC5C5\uBB34\uAD6C\uC5ED,\uB3C4\uC18C\uB9E4', '\uC218\uC2E0,\uB204\uB9AC\uD14C\uD06C {N} \uACFC\uC7A5\uB2D8 \uADC0\uD558,\uC8FC\uC18C,{A}\n\uC804\uACB0,\uC124\uC544\uB984 \uC8FC\uC784,\uC5C5\uBB34\uAD6C\uC5ED,\uB3C4\uC18C\uB9E4'),
    @('PN-15 a label set apart with tabs; a field inside a cell below a name', '.txt', '\uC131\t\uBA85 : \uC624\uD0DC\uC591\n\n\uC131\uBA85 :\t\uC784\uB3C4\uD604\t(\uC11C\uBA85)\n\uC804\uD654 : 010-0123-4567\t\uC8FC\uC18C : \uC5C6\uB294\uC2DC 7\t\uC131\uBA85 : \uC724\uBCF4\uB77C', '\uC131\t\uBA85 : {N}\n\n\uC131\uBA85 :\t{N}\t(\uC11C\uBA85)\n\uC804\uD654 : {P}\t\uC8FC\uC18C : {A}\t\uC131\uBA85 : {N}'),
    # shapes nobody had reported
    @('PN-15 an unknown person in front of the word for name; parties side by side; a line up to the first colon', '.txt', '\uB3D9\uC758\uC790 \uC131\uBA85 :  \uCC28\uC740\uBCC4  (\uC11C\uBA85)\n\uBC95\uC815\uB300\uB9AC\uC778   \uCC28\uB3C4\uD604 (\uC778)  \uAD00\uACC4 : \uBD80\n\uAC11  \uD64D\uAE38\uB3D9 (\uC778)        \uC744  \uAE40\uC601\uD76C (\uC778)\n\uCC28\uC740\uBCC4\uC740 \uB3D9\uC758\uD569\uB2C8\uB2E4.', '\uB3D9\uC758\uC790 \uC131\uBA85 :  {N}\n\uBC95\uC815\uB300\uB9AC\uC778   {N} (\uC778)  \uAD00\uACC4 : \uBD80\n\uAC11  {N} (\uC778)        \uC744  {N} (\uC778)\n{N}\uC740 \uB3D9\uC758\uD569\uB2C8\uB2E4.'),
    @('PN-17 one label and a name behind an empty row; another list behind it', '.csv', '\uC774\uB984,\uD559\uB144,\uBE44\uACE0\n\uC120\uC6B0\uC9C4,3,\n\uC644\uB8CC,,\n\uB0A8\uAD81\uC194,2,\uC120\uC6B0\uC9C4 \uB3D9\uC0DD \uC544\uB2D8\n\n\uB2F4\uB2F9,\uC624\uB098\uB77C,\n\n\uAC15\uC0AC\uBA85,\uB2F4\uB2F9\uACFC\uBAA9,\uAC15\uC0AC\uB8CC\n\uD0C1\uC7AC\uD6C8,\uBCF4\uC548,3\n\uD604\uBE48,\uBC95\uB960,3', '\uC774\uB984,\uD559\uB144,\uBE44\uACE0\n{N},3,\n\uC644\uB8CC,,\n{N},2,{N} \uB3D9\uC0DD \uC544\uB2D8\n\n\uB2F4\uB2F9,{N},\n\n\uAC15\uC0AC\uBA85,\uB2F4\uB2F9\uACFC\uBAA9,\uAC15\uC0AC\uB8CC\n{N},\uBCF4\uC548,3\n{N},\uBC95\uB960,3'),
    @('PN-17 a second list in which the role is known', '.csv', '\uC6D4,\uC6D0\uC0DD\uBA85,\uC218\uB0A9\uC77C\n1\uC6D4,\uC120\uC6B0\uC9C4,\uD655\uC778\n\uACC4,,\n2\uC6D4,\uB0A8\uAD81\uC194,2/3\n,,\n\uBC18,\uB2F4\uC784,\uC815\uC6D0\n\uD587\uB2D8\uBC18,\uC624\uB098\uB77C,20\n\uB2EC\uB2D8\uBC18,\uD0C1\uC7AC\uD6C8,20', '\uC6D4,\uC6D0\uC0DD\uBA85,\uC218\uB0A9\uC77C\n1\uC6D4,{N},\uD655\uC778\n\uACC4,,\n2\uC6D4,{N},2/3\n,,\n\uBC18,\uB2F4\uC784,\uC815\uC6D0\n\uD587\uB2D8\uBC18,{N},20\n\uB2EC\uB2D8\uBC18,{N},20'),
    @('PN-16 unknown labels further right in the row and below', '.csv', '\uAE30\uC548\uC790,\uC624\uB098\uB77C,\uAE30\uC548\uC77C,2030-01-02\n\uACB0\uC7AC\uC790,\uD0C1\uC7AC\uD6C8 \uC774\uC0AC,\uC2DC\uD589\uC77C,2030-01-05\n\uC131\uBA85,\uD64D\uAE38\uB3D9,\uC18C\uC18D,\uAC00\uB098\n\uD6C4\uACAC\uD65C\uB3D9\uC778,x,\uAD00\uACC4,\uC9C0\uC778\n\uC9C0\uC778 \uAD00\uACC4 \uD655\uC778', '\uAE30\uC548\uC790,{N},\uAE30\uC548\uC77C,2030-01-02\n\uACB0\uC7AC\uC790,{N} \uC774\uC0AC,\uC2DC\uD589\uC77C,2030-01-05\n\uC131\uBA85,{N},\uC18C\uC18D,\uAC00\uB098\n\uD6C4\uACAC\uD65C\uB3D9\uC778,x,\uAD00\uACC4,\uC9C0\uC778\n\uC9C0\uC778 \uAD00\uACC4 \uD655\uC778'),
    @('PN-13 a strong label without a colon', '.txt', '\uC131\uBA85  \uD64D\uAE38\uB3D9\n\uC608\uAE08\uC8FC \uC548\uC18C\uB77C\n\uC774\uB984\uC744 \uC801\uB294\uB2E4', '\uC131\uBA85  {N}\n\uC608\uAE08\uC8FC {N}\n\uC774\uB984\uC744 \uC801\uB294\uB2E4'),
    @('PN-16 not: unknown labels in the first column', '.csv', '\uB2F4\uB2F9\uC790,\uD64D\uAE38\uB3D9\n\uC9C0\uD5A5\uC810,\uACE0\uAC1D \uB9CC\uC871\n\uC548\uB0B4\uD310,\uC124\uCE58\uD568\n\uC5F0\uB77D\uCC98,010-0123-4567\n\uC9C0\uD5A5\uC810\uACFC \uC548\uB0B4\uD310', '\uB2F4\uB2F9\uC790,{N}\n\uC9C0\uD5A5\uC810,\uACE0\uAC1D \uB9CC\uC871\n\uC548\uB0B4\uD310,\uC124\uCE58\uD568\n\uC5F0\uB77D\uCC98,{P}\n\uC9C0\uD5A5\uC810\uACFC \uC548\uB0B4\uD310'),
    # WL-03, T4-01 .. T4-04: ordinary words that were taken for names
    @('WL-03 a word with a particle and a text that goes on is no name', '.txt', '\uD300\uC7A5: \uC608\uC0B0\uC740 3,000\uB9CC\uC6D0\uC785\uB2C8\uB2E4.\n- \uB0A8\uC740 \uC608\uC0B0\uC740 \uC774\uC6D4\uD55C\uB2E4\n\uAC04\uC0AC: \uB2E8\uAC00\uB294 4,200\uC6D0\uC5D0\uC11C\n\uACE0\uAC1D: \uC804\uD654\uB294 010-0321-6547 \uC774\uACE0\uC694.\n\uACE0\uAC1D: \uC804\uD654\uBC88\uD638\uB294 010-0321-6548 \uC774\uC694.\n\uD300\uC7A5: \uC774\uC790\uB294 3%\n\uACE0\uAC1D: \uC544\uB4E4 \uBE48\uC774\uB791 \uB538 \uBCC4\uC774 \uC788\uC5B4\uC694.\n\uBD80\uC7A5: \uC794\uAE08\uC740 5\uC6D4 3\uC77C', '\uD300\uC7A5: \uC608\uC0B0\uC740 3,000\uB9CC\uC6D0\uC785\uB2C8\uB2E4.\n- \uB0A8\uC740 \uC608\uC0B0\uC740 \uC774\uC6D4\uD55C\uB2E4\n\uAC04\uC0AC: \uB2E8\uAC00\uB294 4,200\uC6D0\uC5D0\uC11C\n\uACE0\uAC1D: \uC804\uD654\uB294 {P} \uC774\uACE0\uC694.\n\uACE0\uAC1D: \uC804\uD654\uBC88\uD638\uB294 {P} \uC774\uC694.\n\uD300\uC7A5: \uC774\uC790\uB294 3%\n\uACE0\uAC1D: \uC544\uB4E4 \uBE48\uC774\uB791 \uB538 \uBCC4\uC774 \uC788\uC5B4\uC694.\n\uBD80\uC7A5: \uC794\uAE08\uC740 5\uC6D4 3\uC77C'),
    @('WL-03~ still names: with a particle, and names that end like one', '.txt', '\uB2F4\uB2F9\uC790: \uAE40\uC601\uD76C\uAC00 010-0123-4567 \uB85C \uC804\uD654\n\uB2F4\uB2F9\uC790: \uC815\uC9C0\uC740 010-0123-4568\n\uBCF4\uD638\uC790: \uC774\uC0C1\uC740 3\uD559\uB144\n\uD559\uC0DD: \uC2E0\uB3D9\uC740 (\uC11C\uBA85)\n\uB2F4\uB2F9\uC790: \uC815\uC774\uB791 \uACFC\uC7A5\n\uC791\uC131\uC790: \uC804\uD558\uC740', '\uB2F4\uB2F9\uC790: {N} {P} \uB85C \uC804\uD654\n\uB2F4\uB2F9\uC790: {N} {P}\n\uBCF4\uD638\uC790: {N} 3\uD559\uB144\n\uD559\uC0DD: {N} (\uC11C\uBA85)\n\uB2F4\uB2F9\uC790: {N} \uACFC\uC7A5\n\uC791\uC131\uC790: {N}'),
    @('T4-01 the question beside the column of names stays', '.csv', '\uD0C0\uC784\uC2A4\uD0EC\uD504,\uC131\uD568,\uBA87 \uBA85\uC774 \uD568\uAED8 \uC624\uC2DC\uB098\uC694?,\uC54C\uB808\uB974\uAE30\uAC00 \uC788\uC73C\uC2E0\uAC00\uC694?\n1,\uAE40\uB3C4\uD604,2,\uC5C6\uC74C\n2,\uC774\uC11C\uC724,1,\uB545\uCF69\n3,\uBC15\uC9C0\uD6C4,3,\uC5C6\uC74C', '\uD0C0\uC784\uC2A4\uD0EC\uD504,\uC131\uD568,\uBA87 \uBA85\uC774 \uD568\uAED8 \uC624\uC2DC\uB098\uC694?,\uC54C\uB808\uB974\uAE30\uAC00 \uC788\uC73C\uC2E0\uAC00\uC694?\n1,{N},2,\uC5C6\uC74C\n2,{N},1,\uB545\uCF69\n3,{N},3,\uC5C6\uC74C'),
    @('T4-01~ other headings', '.csv', '\uD0C0\uC784\uC2A4\uD0EC\uD504,\uC131\uD568,\uC18C\uC18D \uD68C\uC0AC\uC640 \uC9C1\uD568\n1,\uAE40\uB3C4\uD604,\uACFC\uC7A5\n2,\uC774\uC11C\uC724,\uB300\uB9AC\n3,\uBC15\uC9C0\uD6C4,\uC0AC\uC6D0', '\uD0C0\uC784\uC2A4\uD0EC\uD504,\uC131\uD568,\uC18C\uC18D \uD68C\uC0AC\uC640 \uC9C1\uD568\n1,{N},\uACFC\uC7A5\n2,{N},\uB300\uB9AC\n3,{N},\uC0AC\uC6D0'),
    @('T4-01~ a request with a remark in brackets', '.csv', '\uD0C0\uC784\uC2A4\uD0EC\uD504,\uC131\uD568,\uC5F0\uB77D\uCC98\uB97C \uC785\uB825\uD574 \uC8FC\uC138\uC694 (\uC22B\uC790\uB9CC)\n1,\uAE40\uB3C4\uD604,01000001234\n2,\uC774\uC11C\uC724,01000001235', '\uD0C0\uC784\uC2A4\uD0EC\uD504,\uC131\uD568,\uC5F0\uB77D\uCC98\uB97C \uC785\uB825\uD574 \uC8FC\uC138\uC694 (\uC22B\uC790\uB9CC)\n1,{N},{P}\n2,{N},{P}'),
    @('T4-01 not: a name of several words beside the label', '.csv', '\uC131\uBA85,\uC751\uC6B0\uC60C \uBC18 \uC548\n\uAD00\uB9AC\uC790,\uAE40\uB3C4\uD604\n\uC131\uBA85,\uBC15\uC9C0\uD6C4', '\uC131\uBA85,{N}\n\uAD00\uB9AC\uC790,{N}\n\uC131\uBA85,{N}'),
    @('T4-02 titles of the parts of a list; the names below them go on', '.csv', '1\uC870,,\n\uC774\uB984,\uC5F0\uB77D\uCC98,\uC5ED\uD560\n\uAE40\uB3C4\uD604,010-0111-2222,\uC870\uC7A5\n,,\n2\uC870,,\n\uC774\uB984,\uC5F0\uB77D\uCC98,\uC5ED\uD560\n\uBC15\uC9C0\uD6C4,010-0111-2224,\uC870\uC7A5\n,,\n\uCD1D\uBB34\uD300,,\n\uCD5C\uC724\uC544,,x\n,,\n\uC624\uD6C4\uBC18,,\n\uD55C\uC9C0\uC6B0,,x\n,,\n1\uD559\uB144 2\uBC18,,\n\uC11C\uB3C4\uC724,,x\n,,\n3\uC870 \uBA85\uB2E8,,\n\uB098\uCE74\uC870,,x\n,,\n\uAE40\uD604\uC870,,', '1\uC870,,\n\uC774\uB984,\uC5F0\uB77D\uCC98,\uC5ED\uD560\n{N},{P},\uC870\uC7A5\n,,\n2\uC870,,\n\uC774\uB984,\uC5F0\uB77D\uCC98,\uC5ED\uD560\n{N},{P},\uC870\uC7A5\n,,\n\uCD1D\uBB34\uD300,,\n{N},,x\n,,\n\uC624\uD6C4\uBC18,,\n{N},,x\n,,\n1\uD559\uB144 2\uBC18,,\n{N},,x\n,,\n3\uC870 \uBA85\uB2E8,,\n{N},,x\n,,\n{N},,'),
    @('T4-02 not: people with their group', '.csv', '\uC131\uBA85,\uC804\uD654\n\uAE40\uB3C4\uD604 1\uBC18,\n\uB9C8\uB9AC\uC544 2\uBC18,\n\uBC15\uC9C0\uD6C41\uBC18,\n,\n\uC774\uC11C\uC724 2\uC870,\n,\n\uCD5C\uC724\uC544 \uC601\uC5C5\uD300,\n,\n\uC0E4\uC624\uBC0D \uC601\uC5C5\uD300,', '\uC131\uBA85,\uC804\uD654\n{N},\n{N},\n{N},\n,\n{N},\n,\n{N},\n,\n{N},'),
    @('T4-02~ two parts side by side', '.csv', '3\uC870,,4\uC870,\n\uC774\uB984,\uC5F0\uB77D\uCC98,\uC774\uB984,\uC5F0\uB77D\uCC98\n\uAE40\uB3C4\uD604,x,\uC774\uC11C\uC724,x\n,,,\n5\uC870,,6\uC870,\n\uC774\uB984,\uC5F0\uB77D\uCC98,\uC774\uB984,\uC5F0\uB77D\uCC98\n\uBC15\uC9C0\uD6C4,x,\uC815\uD558\uB9B0,x', '3\uC870,,4\uC870,\n\uC774\uB984,\uC5F0\uB77D\uCC98,\uC774\uB984,\uC5F0\uB77D\uCC98\n{N},x,{N},x\n,,,\n5\uC870,,6\uC870,\n\uC774\uB984,\uC5F0\uB77D\uCC98,\uC774\uB984,\uC5F0\uB77D\uCC98\n{N},x,{N},x'),
    @('T4-03 what stands in a free place or in front of a sum; nothing spreads', '.csv', '\uB0A0\uC9DC,\uC131\uBA85,\uC2DC\uAC04,\uC0C1\uD0DC\n1,\uAE40\uB3C4\uD604,2,\uCDE8\uC18C\n2,\uC2E0\uCCAD \uC5C6\uC74C,1,\uD655\uC815\n3,\uD734\uBB34,3,\uD655\uC815\n4,\uCDE8\uC18C,3,\uD655\uC815\n5,\uC608\uC57D \uAC00\uB2A5,3,\uD655\uC815\n6,\uC678 3\uBA85,3,\uD655\uC815\n,\uCD5C\uACE0\uC810,90,\n,\uBC18 \uD3C9\uADE0,80,\n,\uC6D4\uACC4,3,', '\uB0A0\uC9DC,\uC131\uBA85,\uC2DC\uAC04,\uC0C1\uD0DC\n1,{N},2,\uCDE8\uC18C\n2,\uC2E0\uCCAD \uC5C6\uC74C,1,\uD655\uC815\n3,\uD734\uBB34,3,\uD655\uC815\n4,\uCDE8\uC18C,3,\uD655\uC815\n5,\uC608\uC57D \uAC00\uB2A5,3,\uD655\uC815\n6,\uC678 3\uBA85,3,\uD655\uC815\n,\uCD5C\uACE0\uC810,90,\n,\uBC18 \uD3C9\uADE0,80,\n,\uC6D4\uACC4,3,'),
    @('T4-04 the same headings twice side by side', '.csv', '\uAD6C\uBD84,\uC9C1\uC704,\uC131\uBA85,\uD734\uB300\uD3F0,\uC9C1\uC704,\uC131\uBA85,\uD734\uB300\uD3F0,\uBE44\uACE0\n1,\uBC18\uC7A5,\uAE40\uB3C4\uD604,010-0111-2222,\uBC18\uC6D0,\uC774\uC11C\uC724,010-0111-2223,\uBC18\uC6D0 \uAD50\uC721\n2,\uC870\uC7A5,\uBC15\uC9C0\uD6C4,010-0111-2224,\uC11C\uBB34,\uC815\uD558\uB9B0,010-0111-2225,\uC11C\uBB34 \uB2F4\uB2F9', '\uAD6C\uBD84,\uC9C1\uC704,\uC131\uBA85,\uD734\uB300\uD3F0,\uC9C1\uC704,\uC131\uBA85,\uD734\uB300\uD3F0,\uBE44\uACE0\n1,\uBC18\uC7A5,{N},{P},\uBC18\uC6D0,{N},{P},\uBC18\uC6D0 \uAD50\uC721\n2,\uC870\uC7A5,{N},{P},\uC11C\uBB34,{N},{P},\uC11C\uBB34 \uB2F4\uB2F9'),
    @('T4-04~ tasks', '.csv', '\uC784\uBB34,\uC131\uBA85,\uC784\uBB34,\uC131\uBA85\n\uC720\uB3C4,\uAE40\uB3C4\uD604,\uAD6C\uC870,\uC774\uC11C\uC724\n\uC9C0\uD718,\uBC15\uC9C0\uD6C4,\uBC18\uC6D0,\uC815\uD558\uB9B0', '\uC784\uBB34,\uC131\uBA85,\uC784\uBB34,\uC131\uBA85\n\uC720\uB3C4,{N},\uAD6C\uC870,{N}\n\uC9C0\uD718,{N},\uBC18\uC6D0,{N}'),
    # the whole document
    @('name again in the text, with particles', '.txt', '\uC131\uBA85: \uAE40\uD559\uC0DD\n\uAE40\uD559\uC0DD\uC740 \uC654\uB2E4. \uAE40\uD559\uC0DD\uB2D8\uAED8', '\uC131\uBA85: {N}\n{N}\uC740 \uC654\uB2E4. {N}\uB2D8\uAED8'),
    @('not inside a longer word', '.txt', '\uC131\uBA85: \uAE40\uD559\uC0DD\n\uD070\uAE40\uD559\uC0DD xx\uAE40\uD559\uC0DD', '\uC131\uBA85: {N}\n\uD070\uAE40\uD559\uC0DD xx\uAE40\uD559\uC0DD'),
    @('two-letter name: particle or no Korean behind', '.txt', '\uC131\uBA85: \uC774\uC194\n\uC774\uC194\uC740 \uC654\uB2E4. \uC774\uC194, \uC774\uC194\uAE38, \uC774\uC194\uB2D8', '\uC131\uBA85: {N}\n{N}\uC740 \uC654\uB2E4. {N}, \uC774\uC194\uAE38, {N}\uB2D8'),
    @('one-letter name only in the field', '.txt', '\uC131\uBA85: \uC194\n\uC194 \uB098\uBB34', '\uC131\uBA85: {N}\n\uC194 \uB098\uBB34'),
    @('honorific and position in the field', '.txt', '\uB2F4\uB2F9\uC790: \uAC15\uB098\uB798\uB2D8\n\uCC38\uC11D\uC790: \uC774\uD558\uB298 \uACFC\uC7A5\n\uAC15\uB098\uB798, \uC774\uD558\uB298 \uCC38\uC11D', '\uB2F4\uB2F9\uC790: {N}\uB2D8\n\uCC38\uC11D\uC790: {N} \uACFC\uC7A5\n{N}, {N} \uCC38\uC11D'),
    @('spread-out name', '.txt', '\uC131\uBA85: \uAE40 \uD559 \uC0DD\n\uAE40\uD559\uC0DD \uD655\uC778', '\uC131\uBA85: {N}\n{N} \uD655\uC778'),
    @('spread-out later', '.txt', '\uC131\uBA85: \uAE40\uD559\uC0DD\n\uC11C\uBA85 \uAE40 \uD559 \uC0DD', '\uC131\uBA85: {N}\n\uC11C\uBA85 {N}'),
    @('English name of two words, any case; one word stays in its field', '.txt', 'Name: Alex Sample\nALEX SAMPLE and Alex\n\nName: Robin\nRobin', 'Name: {N}\n{N} and Alex\n\nName: {N}\nRobin'),
    @('the same address again', '.txt', '\uC8FC\uC18C: \uC5C6\uB294\uC2DC \uAC00\uC9DC\uB85C 12\n\uBC30\uC1A1\uC740 \uC5C6\uB294\uC2DC \uAC00\uC9DC\uB85C 12 \uB85C, \uC5C6\uB294\uC2DC \uAC00\uC9DC\uB85C 1 \uC544\uB2D8', '\uC8FC\uC18C: {A}\n\uBC30\uC1A1\uC740 {A} \uB85C, {A} \uC544\uB2D8')
)

foreach ($c in $Cases) {
    $c2 = $c
    Invoke-Case ('PN ' + $c2[0]) {
        $r = Invoke-Pass (X $c2[2]) $c2[1]
        $m = $r.State.Markers
        $want = (X $c2[3]).Replace('{N}', $m['NAME']).Replace('{A}', $m['ADDR']).Replace('{P}', $m['PHONE']).Replace('{C}', $m['ACCT']).Replace('{E}', $m['EMAIL']).Replace('{R}', $m['RRN']).Replace('{B}', $m['BRN'])
        Assert-True ($r.Text -ceq $want) ('the redacted text is not the expected one (' + $r.Count + ' findings)')
        Assert-Equal 0 $r.Again 'a second pass finds nothing'
    }
}

Invoke-Case 'PN-07 every strong label, address label and role of the lists works as "label: value"' {
    $items = Get-PcgList -FileName 'pii-context.json'
    foreach ($pair in @(@('NAME_STRONG', 'NAME', '\uC5C6\uB294\uC2DC \uAC00\uC9DC\uB85C 12'), @('ADDRESS_FIELD', 'ADDR', '\uC5C6\uB294\uC2DC \uAC00\uC9DC\uB85C 12'), @('ROLE', 'NAME', '\uAC15\uD558\uB298'))) {
        $item = @($items | Where-Object { $_.group -ceq $pair[0] })[0]
        foreach ($label in (@($item.ko) + @($item.en))) {
            $r = Invoke-Pass ($label + ': ' + (X $pair[2]))
            Assert-True ($r.Text -ceq ($label + ': ' + $r.State.Markers[$pair[1]])) ('a label of ' + $pair[0] + ' does not work')
        }
    }
}

Invoke-Case 'PN-06 a cell or text that only contains a label word is a value' {
    $cfg = Get-PcgRedactFieldConfig
    foreach ($v in @('\uC740\uD589\uB3D9 12-3', '\uBB38\uC758\uBA74 1', '\uC0C1\uB2F4\uD300 \uBC15\uCCA0\uC218', '\uCE74\uB4DC\uC0AC \uC774\uBCA4\uD2B8', '\uC804\uD654 010-0123-4567', '\uC0C1\uD488 \uC774\uB984', '\uD30C\uC77C\uBA85\uCE6D', '\uD648\uD398\uC774\uC9C0 \uC8FC\uC18C \uC548\uB0B4', '\uC774\uB984 \uC5C6\uC74C', 'File name', 'phone call notes')) {
        Assert-Equal '' (Get-PcgRedactLabel $cfg (X $v)) 'is taken for a label'
    }
    foreach ($p in @(@('H.P', 'PHONE'), @('*\uBCF4\uD638\uC790 \uC131\uBA85(\uAD00\uACC4)', 'NAME'), @('\uB300 \uD45C \uC790', 'ROLE'), @('\uC131\uBA852', 'NAME'), @('\uBE44\uC0C1 \uC5F0\uB77D\uCC98 1', 'PHONE+ROLE'), @('\uD658\uBD88 \uACC4\uC88C\uBC88\uD638', 'ACCT'), @('\uC131\uBA85/\uC5F0\uB77D\uCC98', 'NAME+PHONE'), @('\uC131\uBA85/\uC601\uBB38', 'NAME'), @('\uD68C\uC6D0\uBC88\uD638', 'COUNTER'), @('\uBE44\uACE0', 'OTHER'))) {
        Assert-Equal $p[1] (Get-PcgRedactLabel $cfg (X $p[0])) 'kind of a label'
    }
}

Invoke-Case 'PN-09 what is remembered: names without markdown, titles and departments; no everyday words' {
    $r = Invoke-Pass (X '\uC131\uBA85: **\uAC15\uD558\uB298**\n\uB2F4\uB2F9\uC790: \uC601\uC5C5\uBD80 \uC724\uBCF4\uB77C \uACFC\uC7A5\n\uC791\uC131\uC790: \uAD00\uB9AC\uD300\n\uB2F4\uB2F9\uC790: \uB0B4\uC77C\n\uC131\uBA85: \uB85C\uB9CC\n\uCC38\uC11D\uC790: \uBC15 \uCCA0\uC218, \uAE40 \uC601 \uD76C')
    Assert-Equal (X '\uAC15\uD558\uB298,\uAE40\uC601\uD76C,\uB85C\uB9CC,\uBC15\uCCA0\uC218,\uC724\uBCF4\uB77C') ((@($r.State.Names.Keys) | Sort-Object { [string]$_ } -Culture 'ko-KR') -join ',') 'names'
}

Invoke-Case 'PN-03 list: found anywhere, rule P-NAME-03; the other sources use P-NAME-01 and P-NAME-02' {
    $r = Invoke-Pass (X '\uC624\uB298 \uBC15\uBC14\uB2E4\uAC00 \uC654\uB2E4. \uC131\uBA85: \uAE40\uD559\uC0DD, \uAE40\uD559\uC0DD') '.txt' @((X '\uBC15\uBC14\uB2E4'))
    $n = $r.State.Markers['NAME']
    Assert-True ($r.Text -ceq (X '\uC624\uB298 {N}\uAC00 \uC654\uB2E4. \uC131\uBA85: {N}, {N}').Replace('{N}', $n)) 'text'
    $r = Invoke-Pass (X '\uBC15\uBC14\uB2E4\n\uC131\uBA85: \uAE40\uD559\uC0DD\n\uAE40\uD559\uC0DD') '.txt' @((X '\uBC15\uBC14\uB2E4'))
    Assert-Equal 'P-NAME-01,P-NAME-02,P-NAME-03' ((@($r.State.Rules) | Sort-Object) -join ',') 'rules'
}

Invoke-Case 'PN-03 list file: UTF-8 with and without mark, CRLF, blank lines, one-letter names, limits, bad bytes' {
    $p = Join-Path $Work 'names.txt'
    $utf8 = New-Object System.Text.UTF8Encoding($false)
    $text = X '\uAE40\uD559\uC0DD\r\n\r\n  \uC774\uD558\uB298  \r\n\uC194\r\nAlex Sample\r\n'
    foreach ($bom in @($false, $true)) {
        [System.IO.File]::WriteAllText($p, $text, (New-Object System.Text.UTF8Encoding($bom)))
        $s = New-PcgRedactState 'ko'
        Assert-Equal 1 (Import-PcgRedactNames $s $p).Short 'one name of one letter'
        Assert-Equal 3 $s.Names.Count 'names'
        Assert-True $s.Names.ContainsKey((X '\uC774\uD558\uB298')) 'trimmed'
    }
    [System.IO.File]::WriteAllText($p, ("ab`n" * 5000), $utf8)
    [void](Import-PcgRedactNames (New-PcgRedactState 'ko') $p)
    foreach ($bad in @(@('names_many', $utf8.GetBytes("ab`n" * 5001)), @('names_file', [byte[]]@(0xB1, 0xE8, 0x0A)), @('names_missing', $null))) {
        if ($null -eq $bad[1]) { $q = Join-Path $Work 'missing.txt' } else { $q = $p; [System.IO.File]::WriteAllBytes($p, $bad[1]) }
        $msg = ''
        try { [void](Import-PcgRedactNames (New-PcgRedactState 'ko') $q) } catch { $msg = $_.Exception.Message }
        Assert-Equal ('pcg-redact:' + $bad[0]) $msg 'reason'
    }
}

function Invoke-List {
    # Runs a text with a list file. Returns the result of Invoke-Pass with Info = what the import says.
    param([string]$List, [string]$Text, [string]$Ext = '.txt')
    $p = Join-Path $Work 'list.txt'
    [System.IO.File]::WriteAllText($p, (X $List), (New-Object System.Text.UTF8Encoding($false)))
    $state = New-PcgRedactState 'ko'
    $info = Import-PcgRedactNames $state $p
    $r = Invoke-PcgRedactTextPass $state (X $Text) $Ext
    $again = Invoke-PcgRedactTextPass $state $r.Text $Ext
    Assert-Equal 0 $again.Count 'a second pass finds nothing'
    $bytes = (New-Object System.Text.UTF8Encoding($false)).GetBytes($r.Text)
    Assert-Equal 0 (Find-PcgRedactLeft $state $bytes $Ext) 'the plain comparison finds nothing either'
    return @{ Text = $r.Text.Replace($state.Markers['NAME'], '{N}'); Info = $info; State = $state }
}

# PN-20: complete addresses without a field name, and as many texts that only look a little like one ('' = unchanged)
$Places = @(
    @('\uC11C\uC6B8\uD2B9\uBCC4\uC2DC \uAC15\uB0A8\uAD6C \uAC00\uC0C1\uB300\uB85C 123, 4\uCE35 401\uD638 (\uAC00\uC0C1\uB3D9, \uAC00\uB098\uBE4C\uB529)', '{A}'), @('\uBD80\uC0B0 \uD574\uC6B4\uB300\uAD6C \uAC00\uC0C1\uB85C 12', '{A}'), @('\uACBD\uAE30 \uC131\uB0A8\uC2DC \uBD84\uB2F9\uAD6C \uAC00\uC0C1\uB85C12\uBC88\uAE38 5-3 103\uB3D9 1201\uD638', '{A}'),
    @('\uACBD\uAE30\uB3C4 \uC131\uB0A8 \uBD84\uB2F9\uAD6C \uAC00\uC0C1\uB3D9 12-3', '{A}'), @('\uC804\uBD81\uD2B9\uBCC4\uC790\uCE58\uB3C4 \uC5C6\uB294\uAD70 \uAC00\uC0C1\uC74D \uC0C8\uB4E4\uAE38 45', '{A}'), @('\uAC15\uC6D0\uB3C4 \uC5C6\uB294\uAD70 \uAC00\uC0C1\uBA74 \uC0C8\uB4E4\uB9AC \uC0B0 12-3', '{A}'),
    @('\uAC15\uB0A8\uAD6C \uC5ED\uC0BC\uB3D9 123\uBC88\uC9C0 \uAC00\uB098\uC544\uD30C\uD2B8 101\uB3D9 502\uD638', '{A}'), @('\uB300\uAD6C \uC911\uAD6C \uAC00\uC0C11\uAE38 7 \uD587\uC0B4\uB9C8\uC744 3\uB3D9 201\uD638', '{A}'), @('\uC885\uB85C\uAD6C \uAC00\uC0C12\uAC00 45', '{A}'),
    @('\uC5C6\uB294\uAD11\uC5ED\uC2DC \uC11C\uAD6C \uC194\uBC14\uB78C\uB85C 6120, 7\uB3D9 1103\uD638\uB85C \uBCF4\uB0B4 \uC8FC\uC138\uC694', '{A}\uB85C \uBCF4\uB0B4 \uC8FC\uC138\uC694'), @('\uC0AC\uB294 \uACF3\uC740 \uC81C\uC8FC\uC2DC \uAC00\uC0C1\uB85C 33\uC774\uACE0 \uC9C1\uC7A5\uC740 \uC11C\uADC0\uD3EC\uC2DC \uAC00\uC0C1\uAE38 9\uC785\uB2C8\uB2E4', '\uC0AC\uB294 \uACF3\uC740 {A}\uC774\uACE0 \uC9C1\uC7A5\uC740 {A}\uC785\uB2C8\uB2E4'),
    @('\uC138\uC885\uD2B9\uBCC4\uC790\uCE58\uC2DC \uAC00\uC0C1\uB85C 5 \uC778\uADFC \uCE74\uD398', '{A} \uC778\uADFC \uCE74\uD398'), @('\uC778\uCC9C\uAD11\uC5ED\uC2DC \uB0A8\uB3D9\uAD6C \uAC00\uC0C1\uB85C 77 \uC9C0\uD558 1\uCE35', '{A}'), @('\uAD11\uC8FC\uAD11\uC5ED\uC2DC \uBD81\uAD6C \uAC00\uC0C1\uB85C 88, \uD587\uC0B4\uAE30\uC219\uC0AC B\uB3D9 302\uD638', '{A}'), @('\uCDA9\uB0A8 \uC5C6\uB294\uC2DC \uAC00\uC0C1\uB85C 7-1', '{A}'),
    @('\uACBD\uAE30 \uC6A9\uC778\uC2DC \uC218\uC9C0\uAD6C \uAC00\uC0C1\uB85C 12 \uAC00\uC628\uB9C8\uC744 1\uB2E8\uC9C0 101\uB3D9 1101\uD638', '{A}'), @('\uC778\uCC9C \uC5F0\uC218\uAD6C \uAC00\uC0C1\uB300\uB85C 123 \uB798\uC628 \uB354 \uD790 101\uB3D9 1101\uD638', '{A}'), @('\uC11C\uC6B8 \uB178\uC6D0\uAD6C \uAC00\uC0C1\uB3D9 123 \uAC00\uC628 \uC8FC\uACF5 \uC544\uD30C\uD2B8 101\uB3D9 1101\uD638', '{A}'), @('\uC778\uCC9C \uC5F0\uC218\uAD6C \uAC00\uC0C1\uB300\uB85C 123 \uAC00\uC628\uB9C8\uC744 \uC544\uD30C\uD2B8 101\uB3D9 1101\uD638', '{A}'),
    @('\uC11C\uC6B8 \uAC15\uB0A8\uAD6C \uAC00\uC0C1\uB3D9 123 \uAC00\uC628\uB9C8\uC744 3\uB2E8\uC9C0\uC544\uD30C\uD2B8 101\uB3D9 1101\uD638', '{A}'), @('\uC778\uCC9C \uC5F0\uC218\uAD6C \uAC00\uC0C1\uB300\uB85C 123, 101\uB3D9 1101\uD638 \uAC00\uC628\uD478\uB974\uC9C0\uC624', '{A}'), @('\uAC15\uB0A8\uAD6C \uAC00\uC0C1\uB85C 12, \uAC00\uC628\uB9C8\uC744 3\uB2E8\uC9C0 101\uB3D9 1101\uD638\uB85C \uBC30\uC1A1', '{A}\uB85C \uBC30\uC1A1'),
    @('\uC11C\uC6B8 \uC911\uAD6C \uC744\uC9C0\uB85C2\uAC00 912-1\uC5D0\uC11C \uB9CC\uB098\uC694', '{A}\uC5D0\uC11C \uB9CC\uB098\uC694'), @('\uC11C\uC6B8 \uC885\uB85C\uAD6C \uC885\uB85C3\uAC00 910 \uAC00\uC628\uBE4C\uB529 5\uCE35', '{A}'), @('\uC11C\uC6B8 \uC911\uAD6C \uCDA9\uBB34\uB85C4\uAC00 126 \uAC00\uC628\uC0C1\uAC00 201\uD638', '{A}'), @('\uC11C\uC6B8 \uC885\uB85C\uAD6C \uC885\uB85C5\uAC00 123\uBC88\uC9C0', '{A}'),
    @('\uAC15\uB0A8\uAD6C \uAC00\uC0C1\uB85C 12\uC5D0\uC11C \uD68C\uC758 \uD6C4 3\uCE35\uC73C\uB85C \uC774\uB3D9', '{A}\uC5D0\uC11C \uD68C\uC758 \uD6C4 3\uCE35\uC73C\uB85C \uC774\uB3D9'), @('\uAC15\uB0A8\uAD6C \uAC00\uC0C1\uB85C 12 \uBC29\uBB38\uC740 \uC624\uD6C4\uC5D0 2\uB3D9 \uC55E\uC5D0\uC11C', '{A} \uBC29\uBB38\uC740 \uC624\uD6C4\uC5D0 2\uB3D9 \uC55E\uC5D0\uC11C'),
    # WL-01: whatever is said behind the room
    @('\uC11C\uC6B8 \uB9C8\uD3EC\uAD6C \uAC00\uC0C1\uB85C 45 3\uCE35 302\uD638\uC694', '{A}\uC694'), @('\uC11C\uC6B8 \uB9C8\uD3EC\uAD6C \uAC00\uC0C1\uB85C 50 101\uB3D9 302\uD638\uC608\uC694', '{A}\uC608\uC694'), @('\uC11C\uC6B8 \uB9C8\uD3EC\uAD6C \uAC00\uC0C1\uB85C 55 302\uD638\uC774\uACE0\uC694 \uB0B4\uC77C \uBD2C\uC694', '{A}\uC774\uACE0\uC694 \uB0B4\uC77C \uBD2C\uC694'),
    @('\uC11C\uC6B8 \uB9C8\uD3EC\uAD6C \uAC00\uC0C1\uB85C 56 302\uD638\uAD6C\uC694', '{A}\uAD6C\uC694'), @('\uC11C\uC6B8 \uB9C8\uD3EC\uAD6C \uAC00\uC0C1\uB85C 57 302\uD638\uC778\uB370\uC694, \uC606\uC740 3\uCE35\uC774\uC5D0\uC694', '{A}\uC778\uB370\uC694, \uC606\uC740 3\uCE35\uC774\uC5D0\uC694'), @('\uC11C\uC6B8 \uB9C8\uD3EC\uAD6C \uAC00\uC0C1\uB85C 58 302\uD638\uAC70\uB4E0', '{A}\uAC70\uB4E0'), @('\uC11C\uC6B8 \uB9C8\uD3EC\uAD6C \uAC00\uC0C1\uB85C 59 101\uB3D9\uC774\uC5D0\uC694', '{A}\uC774\uC5D0\uC694'),
    @('\uC11C\uC6B8 \uB9C8\uD3EC\uAD6C \uAC00\uC0C1\uB85C 60 302\uD638\uC694 \uADF8\uB9AC\uACE0 3\uCE35 \uCCAD\uC18C', '{A}\uC694 \uADF8\uB9AC\uACE0 3\uCE35 \uCCAD\uC18C'), @('\uC11C\uC6B8 \uB9C8\uD3EC\uAD6C \uAC00\uC0C1\uB85C 61 2\uD638\uC120 \uC5ED', '{A} 2\uD638\uC120 \uC5ED'), @('\uC11C\uC6B8 \uB9C8\uD3EC\uAD6C \uAC00\uC0C1\uB85C 62 \uADFC\uCC98 2\uD638\uAE30 \uC810\uAC80', '{A} \uADFC\uCC98 2\uD638\uAE30 \uC810\uAC80'),
    # not addresses
    @('\uC11C\uC6B8 \uC911\uAD6C \uC744\uC9C0\uB85C3\uAC00 \uB9DB\uC9D1 2\uACF3', ''), @('\uC885\uB85C3\uAC00 1\uBC88 \uCD9C\uAD6C', ''), @('\uAC15\uB0A8\uAD6C 1\uB2E8\uC9C0 \uC8FC\uBBFC \uD68C\uC758', ''), @('\uC744\uC9C0\uB85C 2\uCC28 \uACF5\uC0AC', ''),
    @('\uBD80\uC0B0 \uC9C0\uC810 \uD68C\uC758', ''), @('\uAC15\uB0A8\uAD6C \uD68C\uC758 3\uAC74', ''), @('3\uB3D9 2\uCE35 \uD68C\uC758\uC2E4', ''), @('\uC9C0\uD558\uCCA0 2\uD638\uC120 \uAC15\uB0A8\uB300\uB85C \uBC29\uD5A5', ''), @('\uACBD\uBD80\uACE0\uC18D\uB3C4\uB85C 12km \uC815\uCCB4', ''), @('\uAC00\uC0C1\uB85C \uC0B0\uCC45, \uC0C8\uB4E4\uAE38 \uCD95\uC81C', ''),
    @('\uC11C\uC6B8\uC2DC \uBCC4\uB3C4\uB85C 3\uC77C \uC548\uC5D0 \uC81C\uCD9C', ''), @('\uBD80\uC0B0\uC2DC \uC9C0\uC6D0\uC73C\uB85C 3,000\uC6D0 \uD560\uC778', ''), @('\uC11C\uC6B8\uC2DC \uC870\uB840 \uC81C12\uC870 \uC81C3\uD56D', ''), @('\uB2E4\uC2DC \uC0C8\uB85C 2\uBA85 \uBAA8\uC9D1', ''), @('\uC77C\uC2DC \uBCC4\uB3C4\uB85C 2030-01-02 \uACF5\uC9C0', ''),
    @('\uAC15\uB0A8\uAD6C \uD65C\uB3D9 3\uD68C, \uC11C\uCD08\uAD6C \uBD09\uC0AC\uD65C\uB3D9 2\uC2DC\uAC04', ''), @('\uC11C\uC6B8 \uC62C\uB9BC\uD53D\uB300\uB85C 3\uCC28\uB85C \uACF5\uC0AC', ''), @('\uB300\uAD6C \uACBD\uAE30\uB85C 3\uB300 2 \uC2B9\uB9AC', ''), @('\uB3C4\uAD6C \uC815\uB9AC 12\uAC1C, \uCE5C\uAD6C \uC6B0\uB9AC 3\uBA85', '')
)
$no = 0
foreach ($c in $Places) {
    $no++
    $c2 = $c
    $n2 = $no
    Invoke-Case ('PN-20 address ' + $n2) {
        $want = $c2[1]
        if ($want.Length -eq 0) { $want = $c2[0] }
        foreach ($ext in @('.txt', '.csv')) {
            $front = '\uBE44\uACE0: '
            $back = ''
            if ($ext -ceq '.csv') { $front = "\uAD6C\uBD84,\uAE30\uC219\uC0AC`n1,`""; $back = '"' }
            $r = Invoke-Pass (X ($front + $c2[0] + $back)) $ext
            Assert-True ($r.Text.Replace($r.State.Markers['ADDR'], '{A}') -ceq (X ($front + $want + $back))) ('another result in ' + $ext)
            Assert-Equal 0 $r.Again 'a second pass finds nothing'
            if ($r.Count -gt 0) { Assert-Equal 'P-ADDR-02' (@($r.State.Rules) -join ',') 'rule'; Assert-Equal 0 $r.State.Counts.ADDR.certain 'tier' }
        }
    }
}

# name, list, text, expected
$Lists = @(
    @('DOC2-01 names of several words, every way to write the blanks', '\uC751\uC6B0\uC60C \uD2F0 \uD750\uC5C9\n\uB9C8\uB9AC\uC544 \uAC00\uB974\uC2DC\uC544\n\uC0AC\uB77C \uC874\uC2A4\n\uC54C\uB809\uC0B0\uB354 \uAE40\nMaria Garcia', '\uC751\uC6B0\uC60C \uD2F0 \uD750\uC5C9 \uD559\uC0DD. \uC751\uC6B0\uC60C\uD2F0\uD750\uC5C9\uC740, \uC751\uC6B0\uC60C  \uD2F0\u00A0\uD750\uC5C9\uC774. \uB9C8\uB9AC\uC544 \uAC00\uB974\uC2DC\uC544\uC640 \uB9C8\uB9AC\uC544\uAC00\uB974\uC2DC\uC544. \uC0AC\uB77C   \uC874\uC2A4, \uC54C\uB809\uC0B0\uB354 \uAE40\nMARIA GARCIA, Maria\u00A0Garcia', '{N} \uD559\uC0DD. {N}\uC740, {N}\uC774. {N}\uC640 {N}. {N}, {N}\n{N}, {N}'),
    @('PN-11 any surname and length', '\uB450\uB8E8\uBBF8\n\uAC00\uC628\uB204\uB9AC\uBE5B\n\uB0A8\uAD81\uBBFC\n\uD669\uBCF4 \uAC00\uB78C', '\uB450\uB8E8\uBBF8 \uBCF6\uC74C \uB450\uB8E8\uBBF8\uAC00 \uC628\uB2E4. \uAC00\uC628\uB204\uB9AC\uBE5B\uC740 \uC0C8. \uB0A8 \uAD81 \uBBFC, \uB0A8\uAD81 \uBBFC. \uD669\uBCF4\uAC00\uB78C', '{N} \uBCF6\uC74C {N}\uAC00 \uC628\uB2E4. {N}\uC740 \uC0C8. {N}, {N}. {N}'),
    @('PN-11 a listed name that is also the word of a field', '\uC131\uBA85\nMajor\nTitle', 'Major and Title', '{N} and {N}'),
    @('PN-11 names of two letters', '\uC774\uC740\n\uAD6D\uC0C1', '\uC774\uC740\uC774 \uC654\uB2E4. \uC774\uC740 \uD559\uC0DD, \uC774 \uC740 \uB2D8. \uC774 \uC740\uD589\uC740 \uC774\uC740\uD589. \uAD6D\uC0C1\uD638\uB294 \uAD6D\uC0C1\uC740', '{N}\uC774 \uC654\uB2E4. {N} \uD559\uC0DD, {N} \uB2D8. \uC774 \uC740\uD589\uC740 {N}\uD589. {N}\uD638\uB294 {N}\uC740'),
    @('RW-04 PN-22 a listed name of two letters, whatever follows', '\uD5C8\uC900', '\uD5C8\uC900\uC774\uC5D0\uC694 \uD5C8\uC900\uC774\uC138\uC694 \uD5C8\uC900\uC774\uACE0 \uD5C8\uC900\uC778\uB370\uC694 \uD5C8\uC900\uB2D8\uC774\uC138\uC694 \uD5C8\uC900\uBD80\uBAA8\uB2D8 \uD5C8\uC900\uB4DC\uB9BC \uD5C8\uC900\uC62C\uB9BC \uD5C8\uC900\uACB0\uC11D \uD5C8\uC900\uD655\uC778 \uD5C8\uC900', '{N}\uC774\uC5D0\uC694 {N}\uC774\uC138\uC694 {N}\uC774\uACE0 {N}\uC778\uB370\uC694 {N}\uB2D8\uC774\uC138\uC694 {N}\uBD80\uBAA8\uB2D8 {N}\uB4DC\uB9BC {N}\uC62C\uB9BC {N}\uACB0\uC11D {N}\uD655\uC778 {N}'),
    @('RW-05 U-02 PN-22 a listed name behind a letter', '\uAE40\uAC00\uC628\n\uCD5C\uC9C0\uC6B0\n\uB098\uC728', '\uC131\uBA85\uAE40\uAC00\uC628 \uB2F4\uB2F9\uC790\uAE40\uAC00\uC628 \uD658\uC790\uBA85\uAE40\uAC00\uC628 (\uC8FC)\uAC00\uC628\uAE40\uAC00\uC628 2\uD559\uB144\uCD5C\uC9C0\uC6B0 \uD559\uC0DD\uCD5C\uC9C0\uC6B0\uB294 \uACFC\uC7A5\uC774\uB098\uC728\uC785\uB2C8\uB2E4 \uBCF4\uD638\uC790\uB098\uC728\uC640', '\uC131\uBA85{N} \uB2F4\uB2F9\uC790{N} \uD658\uC790\uBA85{N} (\uC8FC)\uAC00\uC628{N} 2\uD559\uB144{N} \uD559\uC0DD{N}\uB294 \uACFC\uC7A5\uC774{N}\uC785\uB2C8\uB2E4 \uBCF4\uD638\uC790{N}\uC640'),
    @('PN-22 with blanks inside, and English words stay words', '\uAE40\uAC00\uC628\nMin', '\uB2F4\uB2F9\uAE40 \uAC00\uC628 \uC811\uC218, Minho\uB294 minor', '\uB2F4\uB2F9{N} \uC811\uC218, Minho\uB294 minor'),
    @('PN-11 names of one letter', '\uC194\n\uAE40', '\uC194\uC740 \uC654\uB2E4. \uC194 \uC120\uC0DD\uB2D8, \uC194, \uAE40\n\uC194 \uB098\uBB34, \uC194\uB098\uBB34, \uC18C\uC194\uC740 \uAE40\uCE58. \uAE40 (\uC778) \uC194[\uC804\uD654]', '{N}\uC740 \uC654\uB2E4. {N} \uC120\uC0DD\uB2D8, {N}, {N}\n\uC194 \uB098\uBB34, \uC194\uB098\uBB34, \uC18C\uC194\uC740 \uAE40\uCE58. {N} (\uC778) {N}[\uC804\uD654]'),
    @('DOC2-02 numbers, titles, brackets, several in a line, phone numbers', '1. \uAE40\uC601\uD76C\n2) \uD64D\uAE38\uB3D9\uB2D8\n\uBC15\uCCA0\uC218 \uC5B4\uBA38\uB2C8\n- \uC774\uD558\uB298(\uC9112)\n\uCD5C\uB098\uBB34, \uAC15\uD558\uB298; \uC724\uBCF4\uB77C\n\uC131\uBA85\n3 \uC11C\uC900\uD638\t010-0999-8888', '\uAE40\uC601\uD76C \uD64D\uAE38\uB3D9 \uBC15\uCCA0\uC218 \uC774\uD558\uB298 \uCD5C\uB098\uBB34 \uAC15\uD558\uB298 \uC724\uBCF4\uB77C \uC11C\uC900\uD638', '{N} {N} {N} {N} {N} {N} {N} {N}'),
    @('PN-19 English names are whole words', 'Min\nMark\nLee', 'Min and Mark met LEE. minor marking, Minho, sleeve, bookmark. Min\uC740 Mark\uB2D8', '{N} and {N} met {N}. minor marking, Minho, sleeve, bookmark. {N}\uC740 {N}\uB2D8'),
    @('WL-02 one apostrophe, hyphen or blank is as good as another', "Liam O'Brien\nO'Brien\nAnne-Marie Dubois\nKai\u2019Lo", 'Liam O\u2019Brien, O\u2019Brien \uBD80\uC7A5, O''Brien, O\u02BCBrien. Anne\u2010Marie Dubois, Anne\u2011Marie\u00A0Dubois, Anne\u2013Marie Dubois. Kai''Lo. It\u2019s', '{N}, {N} \uBD80\uC7A5, {N}, {N}. {N}, {N}, {N}. {N}. It\u2019s'),
    @('S2-4 a list in decomposed Korean', '\u1112\u1169\u11BC\u1100\u1175\u11AF\u1103\u1169\u11BC\n\u200B\uAE40\uC601\uD76C\u200B', '\uD64D\uAE38\uB3D9 \uAE40\uC601\uD76C', '{N} {N}')
)
foreach ($c in $Lists) {
    $c2 = $c
    Invoke-Case ('list: ' + $c2[0]) {
        $r = Invoke-List $c2[1] $c2[2]
        Assert-True ($r.Text -ceq (X $c2[3])) 'the redacted text is not the expected one'
        Assert-Equal 0 $r.Info.Unread 'every line can be read'
    }
}

Invoke-Case 'PN-19 every numbering, every honorific, names of every writing: with blanks, without, with many' {
    # name as it is meant, ways to write it in the document
    $names = @(
        @('\uD30C\uB974\uBE44\uC988 \uB098\uC790\uB85C\uD504', @('\uD30C\uB974\uBE44\uC988 \uB098\uC790\uB85C\uD504', '\uD30C\uB974\uBE44\uC988\uB098\uC790\uB85C\uD504', '\uD30C\uB974\uBE44\uC988   \uB098\uC790\uB85C\uD504')),
        @('\uB808 \uD2F0 \uB9C8\uC774', @('\uB808 \uD2F0 \uB9C8\uC774', '\uB808\uD2F0\uB9C8\uC774', '\uB808  \uD2F0  \uB9C8\uC774', '\uB808\uD2F0 \uB9C8\uC774')),
        @('\uCA50 \uBC18 \uB0A8', @('\uCA50 \uBC18 \uB0A8', '\uCA50\uBC18\uB0A8')),
        @('\uC0E4\uC624\uBC0D', @('\uC0E4\uC624\uBC0D')), @('\uC8FC\uB098\uB798', @('\uC8FC\uB098\uB798', '\uC8FC \uB098\uB798', '\uC8FC \uB098 \uB798')), @('\uB0A8\uAD81\uC194', @('\uB0A8\uAD81\uC194', '\uB0A8\uAD81 \uC194')),
        @('Maria Garcia', @('Maria Garcia', 'MARIA GARCIA', 'Maria  Garcia', 'MariaGarcia')), @('Ana Maria Lopez', @('Ana Maria Lopez')), @('Mark', @('Mark')),
        @('\u91D1\u4F73\u85CD', @('\u91D1\u4F73\u85CD', '\u91D1 \u4F73\u85CD', '\u91D1 \u4F73 \u85CD')), @('\u962E\u6C0F \u862D', @('\u962E\u6C0F \u862D', '\u962E\u6C0F\u862D')))
    $fronts = @('', '1. ', '2) ', '(3) ', '4 ', '\u2464 ', '- ')
    $ends = @('', '\uB2D8', ' \uB2D8', ' \uC528', '\uC528', ' \uC120\uC0DD\uB2D8', '\uC120\uC0DD\uB2D8', ' \uACFC\uC7A5', '\uACFC\uC7A5', ' \uACFC\uC7A5\uB2D8', '(\uC601\uC5C5\uD300)', ' (\uC9112)', ' [\uC2E0\uADDC]', '\t010-0123-4567')
    $n = 0
    foreach ($name in $names) {
        $cfg = Get-PcgRedactFieldConfig
        foreach ($end in $ends) {
            $front = $fronts[$n++ % $fronts.Length]
            $got = Get-PcgRedactListNames $cfg (X ($front + $name[0] + $end))
            Assert-True (($got.Count -eq 1) -and ($got[0] -ceq (X $name[0]))) ('entry ' + $n + ' of the list is not read as its name')
        }
        $r = Invoke-List ('7. ' + $name[0] + '\uB2D8') (($name[1] -join ', ') + '. \uB05D')
        Assert-True ($r.Text -ceq (((@($name[1]) | ForEach-Object { '{N}' }) -join ', ') + (X '. \uB05D'))) ('a way to write entry ' + $n + ' stays')
    }
    # what is left would be too little: the word is the name
    foreach ($w in @('\uAE40\uB300\uB9AC', '\uC774\uC120\uC0DD', '\uD558\uC774\uC548', '\uB9C8\uC774\uD074')) { Assert-Equal (X $w) (Get-PcgRedactListNames (Get-PcgRedactFieldConfig) (X $w))[0] 'kept as it is' }
}

Invoke-Case 'PN-22 two letters inside an unknown word: left, reported, and not called absent' {
    $r = Invoke-List '\uC9C0\uC218\n\uD5C8\uC900\n\uD0C1\uC601\uC218' '\uAC00\uC9C0\uC218\uBAA9\uACFC \uD5C8\uC900\uC758 \uCC45. \uD070\uD5C8\uC900\uBD09'
    Assert-Equal 2 $r.Info.Two 'names of two letters'
    Assert-True ($r.Text -ceq (X '\uAC00{N}\uBAA9\uACFC {N}\uC758 \uCC45. \uD070\uD5C8\uC900\uBD09')) 'text'
    Assert-Equal 2 @($r.State.Listed.Keys | Where-Object { $r.State.Seen.ContainsKey($_) }).Count 'two of three occur'
    Reset-PcgRedactSpots $r.State
    $r.State.Review = $true
    [void](Invoke-PcgRedactTextPass $r.State (X '\uD070\uD5C8\uC900\uBD09\nx') '.txt')
    Assert-Equal (X '\uC904 1 NAME') (@(Get-PcgRedactSpots $r.State | ForEach-Object { $_.where + ' ' + $_.kind }) -join ', ') 'reported'
}

Invoke-Case 'PN-22 speed: 5000 listed names, also inside words, in 1 MB' {
    $s = New-PcgRedactState 'ko'
    $r = New-Object System.Random(7)
    for ($i = 0; $i -lt 5000; $i++) { Add-PcgRedactName $s ((X '\uAE40\uC774\uBC15\uCD5C\uC815\uAC15\uC870\uC724\uC7A5\uC784')[$r.Next(10)] + [string][char](0xAC00 + $r.Next(11000)) + [char](0xAC00 + $r.Next(11000))) 'P-NAME-03' }
    Add-PcgRedactName $s (X '\uAE40\uAC00\uC628') 'P-NAME-03'
    $t = ((X '\uC624\uB298\uC740 \uAE40\uC7A5 \uB2F4\uADF8\uAE30\uC640 \uC774\uC0AC \uC900\uBE44\uB85C \uC815\uC2E0\uC774 \uC5C6\uACE0 \uB2F4\uB2F9\uC790\uC870\uCC28 \uCD5C\uADFC \uC18C\uC2DD\uC744 \uBAA8\uB978\uB2E4 ') * 25000) + (X '\uB2F4\uB2F9\uC790\uAE40\uAC00\uC628')
    $w = [System.Diagnostics.Stopwatch]::StartNew()
    $f = Find-PcgRedactNames $s $t
    Write-Host ('METRIC inside5000 chars=' + $t.Length + ' seconds=' + [Math]::Round($w.Elapsed.TotalSeconds, 2))
    Assert-Equal 1 $f.Count 'the one name is found'
    Assert-True ($w.Elapsed.TotalSeconds -lt 10) 'too slow'
}

Invoke-Case 'PN-19 lines without a name, and names that never occur' {
    $r = Invoke-List '\uAE40\uC601\uD76C\n010-0123-4567\n12345\n\uD64D\uAE38\uB3D9\n\uC194' '\uAE40\uC601\uD76C \uCC38\uC11D'
    Assert-Equal 2 $r.Info.Unread 'two lines hold no name'
    Assert-Equal 3 $r.State.Listed.Count 'three names'
    Assert-Equal 1 @($r.State.Listed.Keys | Where-Object { $r.State.Seen.ContainsKey($_) }).Count 'one of them was found'
}

function Get-Spots {
    # Places the engine reports for a finished text: "where kind count, ..."
    param([string]$Text, [string]$Ext = '.txt')
    $state = New-PcgRedactState 'ko'
    $r = Invoke-PcgRedactTextPass $state (X $Text) $Ext
    Reset-PcgRedactSpots $state
    $state.Review = $true
    $n = (Invoke-PcgRedactTextPass $state $r.Text $Ext).Count
    Assert-Equal 0 $n 'nothing left to mask'
    return (@(Get-PcgRedactSpots $state | ForEach-Object { $_.where + ' ' + $_.kind + ' ' + $_.count }) -join ', ')
}

foreach ($c in @(
        @('a surname in front of a title or a signature', '.txt', '\uC624\uB298 \uD64D\uAE38\uB3D9 \uACFC\uC7A5\uC774 \uC654\uB2E4.\n\uB05D\n\uAE40 \uC601 \uD76C (\uC778)\n\uC724\uBCF4\uB77C\uB2D8, \uC11C\uC900\uD638 \uC120\uC0DD\uB2D8\uAED8', '\uC904 1 NAME 1, \uC904 3 NAME 1, \uC904 4 NAME 2'),
        @('not: words in front of titles', '.txt', '\uC2E0\uADDC \uD68C\uC6D0 \uC548\uB0B4, \uC6B0\uB9AC \uC120\uC0DD\uB2D8, \uC774\uBC88 \uD559\uC0DD, \uC804\uCCB4 \uC9C1\uC6D0, \uB2F4\uB2F9 \uAD50\uC0AC, \uC601\uC5C5\uD300 \uACFC\uC7A5\uB2D8', ''),
        @('numbers nothing explains', '.txt', '\uD655\uC778 0312345678901\n\uB0B4\uC5ED 110234567890\n\uAE08\uC561 1000000000\uC6D0\n\uBC14\uCF54\uB4DC 8801234567893\n2030010112000000 20300101120000\n\uC8FC\uBB38\uBC88\uD638 123456789012', '\uC904 1 NUMBER 1, \uC904 2 NUMBER 1'),
        @('a column of which some cells were masked', '.csv', '\uB2F4\uB2F9,\uBA54\uBAA8\n\uD64D\uAE38\uB3D9,010-0123-4567\n\uAE40\uC601\uD76C,010-0123-4568\n\uC11C\uC900\uD638,\uB9C8\uD604\uC218', '\uC904 4 NAME 1'),
        @('unknown labels with a word for a name, address, phone or account', '.csv', '\uD1B5\uC2E0\uC0AC \uAC00\uC785 \uBA85\uC758,\uAC1C\uD1B5 \uC5F0\uB77D\uCC98 \uBA54\uBAA8,\uAE08\uC561\n\uB85C\uBE48\uD6C4\uB4DC,1012345678,1000000000\n\uD64D\uAE38\uB3D9,\uC5C6\uC74C,1', '\uC904 1\uBD80\uD130 1\uBC88\uC9F8 \uC5F4 (2\uCE78) NAME 2'),
        @('PN-13 a place without a colon that may be an address; not: sentences', '.txt', '\uC219\uC18C \uAC00\uB098\uD638\uD154 1203\uD638\n\uADFC\uBB34\uC7A5\uC18C \uBCF8\uC0AC 3\uCE35\n\uD604 \uAC70\uC8FC\uC9C0 \uC5C6\uB294\uAD11\uC5ED\uC2DC \uC11C\uAD6C\n\uC8FC\uC18C \uBCC0\uACBD\uC740 3\uC77C \uC548\uC5D0 \uC54C\uB9B4 \uAC83\n\uC219\uC18C \uC608\uC57D \uC548\uB0B4', '\uC904 1 ADDR 1, \uC904 2 ADDR 1, \uC904 3 ADDR 1'),
        @('PN-20 a road or a district with a flat; not: a region or road alone', '.csv', '\uAD6C\uBD84,\uAE30\uC219\uC0AC\n1,\uAC00\uC0C1\uB85C 12 103\uB3D9 201\uD638\n2,\uAC15\uB0A8\uAD6C \uD587\uC0B4\uC544\uD30C\uD2B8 103\uB3D9 1201\uD638\n3,\uAC00\uC0C1\uB85C 12\n4,\uAC15\uB0A8\uAD6C', '\uC904 1\uBD80\uD130 2\uBC88\uC9F8 \uC5F4 (2\uCE78) ADDR 2'),
        @('PN-21 a word nobody knows in a role column and behind a role; not: titles, departments, work words', '.csv', '\uBC88\uD638,\uB2F4\uB2F9\uC790,\uBA54\uBAA8\n1,\uD64D\uAE38\uB3D9,x\n2,\uB4C0\uD558\uB298,x\n3,\uC0E4\uC624\uBC0D,\uB2F4\uB2F9: \uBDD4\uB098\uB798\n4,\uBBF8\uC815,x\n5,\uC601\uC5C5\uD300,x\n6,\uD300\uC7A5,x\n7,\uC57C\uAC04,x\n8,\uC678\uC8FC,x', '\uC904 1\uBD80\uD130 2\uBC88\uC9F8 \uC5F4 (2\uCE78) NAME 2, \uC904 4 NAME 1'),
        @('U-01 PN-25 a cell that is a name with a title', '.md', '| \uC548\uAC74 | \uBC1C\uD45C | \uACB0\uB860 |\n|---|---|---|\n| \uC608\uC0B0 | \uAE40\uBBFC\uC218 \uACFC\uC7A5 | \uC2B9\uC778 |\n| \uCC44\uC6A9 | \uC774\uC601\uD76C \uD300\uC7A5 | \uBCF4\uB958 |\n| \uD64D\uBCF4 | \uBC15\uC11C\uC900 \uC120\uC0DD\uB2D8 | \uC2B9\uC778 |\n| \uCD1D\uBB34 | \uC2E0\uADDC \uD68C\uC6D0 | \uC2B9\uC778 |', '\uC904 1\uBD80\uD130 3\uBC88\uC9F8 \uC5F4 (3\uCE78) NAME 3'),
        @('U-01~ every title, and with a word behind it', '.csv', '\uC5C5\uBB34,\uB0B4\uC6A9\n1,\uAE40\uBBFC\uC218 \uBD80\uC7A5\n2,\uC774\uC601\uD76C\uB2D8\n3,\uBC15\uC11C\uC900 \uAC04\uD638\uC0AC\n4,\uC815\uBBFC\uD638 \uACFC\uC7A5 \uD655\uC778\n5,\uC601\uC5C5 \uD300\uC7A5', '\uC904 1\uBD80\uD130 2\uBC88\uC9F8 \uC5F4 (4\uCE78) NAME 4'),
        @('U-03 PN-25 amounts and serial numbers', '.csv', '\uC21C\uBC88,\uB9E4\uCD9C\uC561,S/N,\uBC1C\uC8FC\uBC88\uD638,\uBC1C\uD589\uC77C,\uBE44\uACE0\n1,123456789,1234567890,1234567891,203001011200,x\n2,123456780,1234567892,1234567893,203001011201,\uC774\uC601\uD76C \uB300\uB9AC \uBB38\uC758', '\uC904 3 NAME 1'),
        @('RW-08 somebody: other shapes', '.csv', '\uC785\uD68C\uAD00(\uBC88\uD638),\uB3D9\uC11D\uD55C \uC99D\uC778,\uC131,\uBE44\uACE0\n\uC12D\uB2E4\uC778(26-031),"\uBC30\uC6B0\uC790 \uC778\uC18C\uD76C, \uC790\uB140 2",\uC81C\uAC08,x\n\uC625\uC9C0\uD6C4,"\uC81C\uAC08\uC724, \uC0AC\uBBF8\uB780",\uD0C1,x', '\uC904 1\uBD80\uD130 1\uBC88\uC9F8 \uC5F4 (2\uCE78) NAME 2, \uC904 1\uBD80\uD130 2\uBC88\uC9F8 \uC5F4 (2\uCE78) NAME 2, \uC904 1\uBD80\uD130 3\uBC88\uC9F8 \uC5F4 (2\uCE78) NAME 2'),
        @('RW-08~ in lines: a head of an institution, a name behind a number, odd separators, stars', '.txt', '\uAC00\uC0C1\uAD50\uC721\uC6D0\uC7A5  \uAE30\uB3C4\uD6C8  [\uC9C1\uC778\uC0DD\uB7B5]\n\uC815\uC0B0 \uACC4\uC88C: \uC2E0\uD55C 110-234-567890 \uCC9C\uC9C0\uD6C8\n010\u00B70123\u00B74578\n010_0123_4575\n350412-1******\nhong_gd @ example.com\n\uC6D0\uC7A5 \uD68C\uC758 \uC790\uB8CC\n2030/01/02', '\uC904 1 NAME 1, \uC904 2 NAME 1, \uC904 3 PHONE 1, \uC904 4 PHONE 1, \uC904 5 PHONE 1, \uC904 6 EMAIL 1'),
        @('U-05 a cell with several lines', '.csv', '\uBC88\uD638,\uB0B4\uC6A9\n1,"\uAC00\n\uC774\uC601\uD76C \uB300\uB9AC \uBB38\uC758"', '\uC904 3 NAME 1'),
        @('names of other countries behind a role', '.csv', '\uBC88\uD638,\uB2F4\uB2F9\uC790,\uBA54\uBAA8\n1,\uD64D\uAE38\uB3D9,\uBCF4\uD638\uC790: \uB9C8\uB9AC\uC544 \uC0B0\uD1A0\uC2A4\n2,\uC751\uC6B0\uC60C \uD2F0 \uD750\uC5C9,x', '\uC904 2 NAME 1, \uC904 3 NAME 1'),
        @('the same in a line; not things', '.txt', '\uACC4\uC57D\uC0C1 \uC774\uB984\uD45C\uAE30: \uD64D\uAE38\uB3D9\n\uC0C1\uD488 \uC774\uB984: \uC0AC\uACFC\n\uD30C\uC77C \uC774\uB984: \uBCF4\uACE0\uC11C', '\uC904 1 NAME 1'),
        @('a strong word without a colon inside a line, a name with an unknown word behind it', '.txt', '\uD658\uBD88\uACC4\uC88C: \uAD6D\uBBFC\uC740\uD589 \uC608\uAE08\uC8FC \uC548\uC18C\uB77C\n\uBCF4\uD638\uC790: \uBC30\uC815\uD638 \uD070\uC544\uBC84\uC9C0\uBED8', '\uC904 1 NAME 1, \uC904 2 NAME 1'),
        @('not: titles that begin with a surname, companies, cut columns', '.csv', '\uC131\uBA85,\uC9C1\uD568\n\uD64D\uAE38\uB3D9,\uC784\uC0C1\uC2EC\uB9AC\uC0AC\n\uAE40\uC601\uD76C,\uAE38\uB3D9\uC0C1\uC0AC \uB300\uD45C\n\n\uD488\uBAA9,\uADDC\uACA9\n\uC815\uC218\uAE30,\uC18C', ''),
        @('somebody nobody listed with a full name; addresses under home and work; a role in brackets', '.md', '\uBB38\uC758 (\uB2F4\uB2F9 \uC624\uB098\uB77C)\n| \uD6C4\uACAC\uD65C\uB3D9\uC778 | \uD0C1\uC7AC\uD6C8 | \uBA54\uBAA8 | x |\n\n\uB05D\n\n| \uC9C1\uC7A5 | \uC131\uBA85 | \uC790\uD0DD |\n| \uC5C6\uB294\uC2DC \uAC00\uC0C1\uB85C 1 | \uD64D\uAE38\uB3D9 | \uC5C6\uB294\uC2DC \uAC00\uC0C1\uB85C 2 |', '\uC904 1 NAME 1, \uC904 2 NAME 1'),
        @('WL-04 not: words that only look like a name in front of a role', '.txt', '\uBCD1\uC6D0\uC774\uBA70 \uBCF4\uD638\uC790 [\uC774\uB984]([\uC804\uD654])\uC5D0\uAC8C\n\uD604\uC7A5\uC18C\uC7A5 [\uC774\uB984] / \uC6D0\uCCAD \uAC10\uB3C5 [\uC774\uB984]\n\uC6D0\uCCAD \uAC10\uB3C5 [\uC774\uB984]\n\uD300\uC7A5: \uB2E8\uAC00\uB294 300\uC6D0\n\uAE40\uD558\uB298 \uD300\uC7A5 \uCC38\uC11D', '\uC904 5 NAME 1'),
        @('PN-16 a name label where neither side is certain', '.csv', '\uC131\uBA85,\uD55C\uB098\uB77C\n\uCC28\uBC94\uC704,x\n\uC8FC\uD2B9\uAE30\uC7A5,y', '\uC904 1 NAME 1'))) {
    $c2 = $c
    Invoke-Case ('PN-14 ' + $c2[0]) {
        $got = Get-Spots $c2[2] $c2[1]
        Assert-True ($got -ceq (X $c2[3])) ('places: ' + $got)
    }
}

Invoke-Case 'U-03 PN-25 fifty numbers do not push out a name' {
    $state = New-PcgRedactState 'ko'
    $t = (-join (1..80 | ForEach-Object { (X '\uD655\uC778 ') + (110234567000 + $_) + "`n" })) + (X '\uC774\uC601\uD76C \uB300\uB9AC \uBB38\uC758\n')
    [void](Invoke-PcgRedactTextPass $state $t '.txt')
    Reset-PcgRedactSpots $state
    $state.Review = $true
    [void](Invoke-PcgRedactTextPass $state $t '.txt')
    $all = @(Get-PcgRedactSpots $state)
    Assert-Equal 50 $all.Count 'listed'
    Assert-Equal 81 $state.SpotCount 'counted'
    Assert-Equal 'NAME' $all[0].kind 'the name comes first'
}

Invoke-Case 'T4-02 a merged title inside a list, without an empty row' {
    $state = New-PcgRedactState 'ko'
    $cfg = Get-PcgRedactFieldConfig
    foreach ($c in @(@('\uCD1D\uBB34\uD300', 0), @('\uC0DD\uC0B01\uD300', 0), @('\uAE40\uD604\uC870', 1), @('\uB098\uCE74\uC870', 1), @('\uC601\uC5C5\uBD80', 0))) {
        $table = New-PcgRedactTable
        $table.Rows.Add(@((New-PcgRedactCell 0 (X '\uC131\uBA85') 0), (New-PcgRedactCell 1 (X '\uC804\uD654') 0)))
        $table.Rows.Add(@((New-PcgRedactCell 0 (X '\uD64D\uAE38\uB3D9') 0), (New-PcgRedactCell 1 'x' 0)))
        $table.Rows.Add(@(, (New-PcgRedactCell 0 (X $c[0]) 0 1)))
        $table.Rows.Add(@((New-PcgRedactCell 0 (X '\uC724\uBCF4\uB77C') 0), (New-PcgRedactCell 1 'x' 0)))
        Resolve-PcgRedactTable $state $cfg $table
        Assert-Equal $c[1] ($table.Rows[2][0].Ctx -band 1) 'the title'
        Assert-Equal 1 ($table.Rows[3][0].Ctx -band 1) 'the name below it'
    }
}

Invoke-Case 'PN-14 at most 50 places, all are counted; each place once' {
    $state = New-PcgRedactState 'ko'
    $t = -join (1..80 | ForEach-Object { (X '\uC624\uB298 \uD64D\uAE38\uB3D9 \uACFC\uC7A5\uC774 \uC654\uB2E4.\n') })
    [void](Invoke-PcgRedactTextPass $state $t '.txt')
    Reset-PcgRedactSpots $state
    $state.Review = $true
    [void](Invoke-PcgRedactTextPass $state $t '.txt')
    Assert-Equal 50 @(Get-PcgRedactSpots $state).Count 'listed'
    Assert-Equal 80 $state.SpotCount 'counted'
}

Invoke-Case 'PN-02 speed: 5000 names in 1 MB of text' {
    $names = @()
    for ($i = 0; $i -lt 5000; $i++) { $names += ([string][char](0xAC00 + $i) + [char](0xAC00 + ($i * 7) % 11000) + [char](0xAC00 + ($i * 13) % 11000)) }
    $s = New-PcgRedactState 'ko'
    foreach ($n in $names) { Add-PcgRedactName $s $n 'P-NAME-03' }
    $t = ((X '\uC624\uB298\uC740 \uD68C\uC758\uAC00 \uC788\uACE0 \uB0B4\uC77C\uC740 \uC5C6\uC2B5\uB2C8\uB2E4 ') * 52000) + $names[4999]
    $w = [System.Diagnostics.Stopwatch]::StartNew()
    $f = Find-PcgRedactNames $s $t
    Write-Host ('METRIC names5000 chars=' + $t.Length + ' seconds=' + [Math]::Round($w.Elapsed.TotalSeconds, 2))
    Assert-Equal 1 $f.Count 'the one name is found'
    Assert-True ($w.Elapsed.TotalSeconds -lt 30) 'too slow'
}

Invoke-Case 'markers: ko and en, and a marker that is already there is left alone' {
    $r = Invoke-Pass (X '\uC131\uBA85: \uAE40\uD559\uC0DD 010-0123-4567') '.txt' @() 'en'
    Assert-Equal (X '\uC131\uBA85: [NAME] [PHONE]') $r.Text 'English markers'
    $r = Invoke-Pass (X '\uC131\uBA85: [\uC774\uB984]\n[PHONE] [\uC8FC\uBBFC\uBC88\uD638] 1234567890123')
    Assert-Equal 0 $r.Count 'old markers give neither findings nor context'
}

Invoke-Case 'all engine files share one scope: no function is defined twice' {
    $seen = @{}
    foreach ($f in @(Get-ChildItem -LiteralPath $Engine -Filter '*.ps1') + @(Get-ChildItem -LiteralPath (Join-Path $Root 'engine\common') -Filter '*.ps1') + @(Get-Item -LiteralPath (Join-Path $Root 'engine\redact.ps1'))) {
        foreach ($m in [regex]::Matches([System.IO.File]::ReadAllText($f.FullName), '(?mi)^function\s+([A-Za-z-]+)')) {
            $name = $m.Groups[1].Value
            Assert-True (-not $seen.ContainsKey($name)) ($name + ' is defined in ' + $seen[$name] + ' and in ' + $f.Name)
            $seen[$name] = $f.Name
        }
    }
}

function New-RandomText {
    # One made-up document: conversation, fields, tables, numbers, times, versions, brackets and empty lines in any order.
    param([System.Random]$R)
    $pick = { param($From) $From[$R.Next($From.Length)] }
    $names = @('\uD64D\uAE38\uB3D9', '\uAE40 \uC601 \uD76C', '\uC120\uC6B0\uC9C4', '\uB9C8\uB9AC\uC544 \uC0B0\uD1A0\uC2A4', '\uC774\uC740', 'Maria Garcia', '\u91D1\u4F73\u85CD', '\uC194', '[\uC774\uB984]', '\uBC15')
    $labels = @('\uC131\uBA85', '\uC131    \uBA85', '\uB2F4\uB2F9\uC790', '\uC5F0\uB77D\uCC98', '\uC8FC\uC18C', '\uACC4\uC88C\uBC88\uD638', '\uC608\uAE08\uC8FC', '\uAE30\uD55C', '\uC2E0\uCCAD\uC0AC\uC720', '\uBE44\uACE0', '\uC8FC\uBBFC\uB4F1\uB85D\uBC88\uD638', '\uC131\uBA85/\uC5F0\uB77D\uCC98', '\uD604 \uAC70\uC8FC\uC9C0', '\uAC11', '\uC774\uB984\uD45C\uAE30', '\uC18C\uACC4', '\uC0AC\uC5C5\uC790\uB4F1\uB85D\uBC88\uD638', '\uD55C\uC790', 'Name', '\uD68C\uC6D0\uBC88\uD638')
    $values = @('010-0123-4567', '1001234567', '02-0123-4567', '4111 1111 1111 1111', '5105105105105100', '192.0.2.57', '4.11.0.2301', '370115-3234564', '110-234-567890', '09:12', '2030-01-02 10:00', '1,000\uC6D0', '50%', '\uD655\uC778', '\uC644\uB8CC', '\uCE74\uB4DC', '\uC5C6\uB294\uC2DC \uAC00\uC9DC\uB85C 12, 3\uB3D9', 'a{at}example.com', '110234567890123', '\uAD6D\uBBFC\uC740\uD589', '-', '', '\uC5C6\uC74C', '(\uC778)', '[\uC2E0\uADDC]', ')', '((', '%41', '&nbsp;', '<b>x</b>', '\u200B', '\u1112\u1169\u11BC')
    $words = @('\uD68C\uC758', '\uC548\uB155\uD558\uC138\uC694', '\uBC84\uC804', '\uCE74\uB4DC\uBC88\uD638', '\uC804\uD654', '\u2192', '\uACFC\uC7A5', '\uB2D8', '\uD655\uC778\uD588\uC2B5\uB2C8\uB2E4.', '\uB0B4\uC77C', '\uC811\uC18D', '\uD2F0\uCF13', '\uC8FC\uBB38\uBC88\uD638', '**', '|', '"', '\uC6B0\uC6B8\uD574\uC11C')
    $any = { switch ($R.Next(4)) { 0 { & $pick $names } 1 { & $pick $labels } 2 { & $pick $values } default { & $pick $words } } }
    $sb = New-Object System.Text.StringBuilder
    $rows = $R.Next(1, 14)
    $delim = & $pick @(',', "`t", '|', ' | ', ';')
    $wide = $R.Next(1, 6)
    for ($i = 0; $i -lt $rows; $i++) {
        switch ($R.Next(7)) {
            0 { $line = '09:' + $R.Next(10, 59) + ' ' + (& $pick $names) + ': ' + (& $any) + ' ' + (& $any) }
            1 { $line = (& $pick $labels) + (& $pick @(':', ' : ', ' ', '  ', '\uFF1A')) + (& $any) + (& $pick @('', '  ', ', ')) + (& $any) }
            2 { $line = '' }
            3 { $line = (@(1..$R.Next(1, 9)) | ForEach-Object { & $any }) -join (& $pick @(' ', '  ', ', ', '')) }
            default { $line = (@(1..$wide) | ForEach-Object { & $any }) -join $delim }
        }
        [void]$sb.Append((X $line)).Append((& $pick @("`n", "`n", "`r`n")))
    }
    return $sb.ToString()
}

Invoke-Case 'random documents: no exception, nothing left in the second pass, the places are found' {
    $seed = 20301230
    $rand = New-Object System.Random($seed)
    $kinds = @('.txt', '.md', '.csv', '.tsv')
    $utf8 = New-Object System.Text.UTF8Encoding($false)
    $w = [System.Diagnostics.Stopwatch]::StartNew()
    for ($i = 1; $i -le 200; $i++) {
        $text = New-RandomText $rand
        $ext = $kinds[$i % 4]
        $what = 'seed ' + $seed + ' document ' + $i + ': '
        try {
            $state = New-PcgRedactState 'ko'
            if (($i % 10) -eq 0) { Add-PcgRedactName $state (X '\uB9C8\uB9AC\uC544 \uC0B0\uD1A0\uC2A4') 'P-NAME-03'; [void]$state.Singles.Add((X '\uC194')) }
            $bytes = $utf8.GetBytes($text)
            $left = 1
            for ($round = 1; ($round -le 3) -and ($left -gt 0); $round++) {
                $bytes = Invoke-PcgRedactTextFile $state $bytes $ext
                Reset-PcgRedactSpots $state
                $state.Review = $true
                $left = Test-PcgRedactTextFile $state $bytes $ext
                $state.Review = $false
                if ($left -eq 0) { $left = Find-PcgRedactLeft $state $bytes $ext }
            }
        } catch { throw ($what + $_.Exception.GetType().Name + ' in ' + [System.IO.Path]::GetFileName([string]$_.InvocationInfo.ScriptName) + ' line ' + $_.InvocationInfo.ScriptLineNumber) }
        Assert-Equal 0 $left ($what + 'left after three rounds')
    }
    Write-Host ('METRIC random documents=200 seconds=' + [Math]::Round($w.Elapsed.TotalSeconds, 1))
}

Invoke-Case 'the text engine is pure ASCII and use no regular expression without a time limit' {
    foreach ($f in @('labels.ps1', 'table.ps1', 'places.ps1', 'fields.ps1', 'review.ps1', 'mask.ps1', 'recheck.ps1', 'textfile.ps1')) {
        $src = [System.IO.File]::ReadAllText((Join-Path $Engine $f))
        Assert-True (-not [regex]::IsMatch($src, '[^\x00-\x7F]')) ($f + ' has non-ASCII characters')
        Assert-True (-not [regex]::IsMatch($src, '\[regex\]::|New-Object System\.Text\.RegularExpressions\.Regex\b')) ($f + ' creates its own Regex')
    }
}

if ($OwnTmp) { [System.IO.Directory]::Delete($TmpBase, $true) }
Complete-Tests
