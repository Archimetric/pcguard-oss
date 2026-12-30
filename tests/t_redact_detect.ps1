# t_redact_detect.ps1 - personal data text detection core (03-features 5.7, PR-01..PR-08).
#
# engine\redact\detect.ps1 is called in-process. Every sample value is made up:
#   resident / foreigner numbers: birth years 2030-2099 (or 1800s / 1900 where only the century digit is tested),
#   business numbers: first three digits 001-100, phones: 010-0xxx-xxxx, cards: public test numbers,
#   e-mail: written with {at} and reserved domains.
# Notation in samples: {at} = at sign, {fwat} = full-width at sign, {name} = a word of $W, \uXXXX = that character, | in expectations
# separates type|tier|value. Failure messages carry case ids, types and positions only, never a value.
#
# This file must stay pure ASCII.

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'lib\testlib.ps1')

$Root = Split-Path -Parent $PSScriptRoot
$DetectPs1 = Join-Path $Root 'engine\redact\detect.ps1'
$RulesPath = Join-Path $Root 'rules\redact-rules.json'
$ListPath = Join-Path $Root 'rules\lists\pii-context.json'

$TypeRule = @{
    'RRN' = 'P-RRN-01'; 'FRN' = 'P-FRN-01'; 'CARD' = 'P-CARD-01'; 'BRN' = 'P-BRN-01'
    'EMAIL' = 'P-MAIL-01'; 'PHONE' = 'P-TEL-01'; 'ACCT' = 'P-ACCT-01'
}

# Korean words used in the samples (key = meaning).
$W = @{
    tel = '\uC804\uD654'; contact = '\uC5F0\uB77D\uCC98'; mobile = '\uD734\uB300\uD3F0'; rrn = '\uC8FC\uBBFC\uBC88\uD638'; rrnlong = '\uC8FC\uBBFC\uB4F1\uB85D\uBC88\uD638'; frn = '\uC678\uAD6D\uC778\uB4F1\uB85D\uBC88\uD638'
    card = '\uCE74\uB4DC\uBC88\uD638'; biz = '\uC0AC\uC5C5\uC790\uBC88\uD638'; acct = '\uACC4\uC88C\uBC88\uD638'; acct2 = '\uACC4\uC88C'; mail = '\uC774\uBA54\uC77C'
    shinhan = '\uC2E0\uD55C\uC740\uD589'; kookmin = '\uAD6D\uBBFC'; nonghyup = '\uB18D\uD611'
    order = '\uC8FC\uBB38\uBC88\uD638'; invoice = '\uC1A1\uC7A5'; waybill = '\uC6B4\uC1A1\uC7A5'; doc = '\uBB38\uC11C\uBC88\uD638'; contract = '\uACC4\uC57D\uBC88\uD638'; part = '\uD488\uBC88'; ver = '\uBC84\uC804'
    won = '\uC6D0'; name = '\uC774\uB984'; kim = '\uAE40\uD559\uC0DD'; addr = '\uC8FC\uC18C'; seoul = '\uC11C\uC6B8, \uAC15\uB0A8'; is = '\uC785\uB2C8\uB2E4'; to = '\uC73C\uB85C'; meet = '\uD68C\uC758'; memo = '\uBA54\uBAA8'
    member = '\uD68C\uC6D0\uBC88\uD638'; customer = '\uACE0\uAC1D\uBC88\uD638'; receipt = '\uC811\uC218\uBC88\uD638'; corp = '\uBC95\uC778\uB4F1\uB85D\uBC88\uD638'; corp2 = '\uBC95\uC778\uBC88\uD638'; booking = '\uC608\uC57D\uBC88\uD638'
    staff = '\uC0AC\uBC88'; student = '\uD559\uBC88'; car = '\uCC28\uB7C9\uBC88\uD638'; bank = '\uC740\uD589'; office = '\uD68C\uC0AC\uBC88\uD638'
    title = '\uACE0\uAC1D \uBA85\uB2E8'; amount = '\uAE08\uC561'; server = '\uC11C\uBC84'; date = '\uB0A0\uC9DC'
}

function Expand-Text {
    param([string]$Text)
    $t = [regex]::Unescape(($Text -replace '\\(?!u[0-9A-F]{4}|[nrt])', '\\'))
    foreach ($k in $W.Keys) { $t = $t.Replace('{' + $k + '}', [regex]::Unescape($W[$k])) }
    return $t.Replace('{at}', [string][char]64).Replace('{fwat}', [string][char]0xFF20)
}

$global:RdLoadError = $null
if (-not (Test-Path -LiteralPath $DetectPs1 -PathType Leaf)) {
    $global:RdLoadError = 'engine\redact\detect.ps1 is missing'
} else {
    try { . $DetectPs1 } catch { $global:RdLoadError = 'detect.ps1 failed to load (' + $_.Exception.GetType().Name + ')' }
}

function Invoke-Rd {
    param([string]$Text)
    if ($global:RdLoadError) { throw $global:RdLoadError }
    try { $r = @(Find-PcgPersonalData -Text $Text) } catch { throw ('Find-PcgPersonalData threw ' + $_.Exception.GetType().Name) }
    return , $r
}

function Assert-Findings {
    # Expect: strings 'TYPE|tier|value' in order. Checks count, type, tier, rule id, exact position, order, no overlap.
    param([string]$Text, [string[]]$Expect)
    $t = Expand-Text $Text
    $got = Invoke-Rd $t
    $shape = (@($got | ForEach-Object { $_.type + ':' + $_.tier + ':' + $_.start + '+' + $_.length }) -join ',')
    Assert-True ($got.Count -eq $Expect.Count) ('expected ' + $Expect.Count + ' findings, got ' + $got.Count + ' [' + $shape + ']')
    $from = 0
    for ($i = 0; $i -lt $Expect.Count; $i++) {
        $p = (Expand-Text $Expect[$i]).Split([char[]]'|', 3)
        $at = $t.IndexOf($p[2], $from, [StringComparison]::Ordinal)
        Assert-True ($at -ge 0) 'bad test data: the expected value is not in the text'
        Assert-Equal $p[0] ([string]$got[$i].type) ('type of finding ' + $i + ' [' + $shape + ']')
        Assert-Equal $p[1] ([string]$got[$i].tier) ('tier of finding ' + $i + ' [' + $shape + ']')
        Assert-Equal $TypeRule[$p[0]] ([string]$got[$i].rule_id) ('rule id of finding ' + $i)
        Assert-Equal $at ([int]$got[$i].start) ('start of finding ' + $i)
        Assert-Equal $p[2].Length ([int]$got[$i].length) ('length of finding ' + $i)
        $from = $at + $p[2].Length
    }
}

# id, text, expected findings...
$Cases = @(
    # ---- RRN
    @('RRN+ hyphen, checksum ok', '{rrn} 370115-3234564', 'RRN|certain|370115-3234564'),
    @('RRN+ hyphen, checksum wrong is still certain', '370115-3234560', 'RRN|certain|370115-3234560'),
    @('RRN+ century digit 4, leap day 2048', '480229-4123458', 'RRN|certain|480229-4123458'),
    @('RRN+ century digit 9 (1800s)', '300115-9234567', 'RRN|certain|300115-9234567'),
    @('RRN+ century digit 0 (1800s)', '300115-0234567', 'RRN|certain|300115-0234567'),
    @('RRN+ century digits 1 and 2', '000101-1234567 000101-2234567', 'RRN|certain|000101-1234567', 'RRN|certain|000101-2234567'),
    @('RRN+ joined, checksum ok', '3701153234564', 'RRN|certain|3701153234564'),
    @('RRN+ joined, checksum wrong, context', '{rrnlong}: 3701153234560', 'RRN|certain|3701153234560'),
    @('RRN+ joined, checksum wrong, no context is possible', 'x 3701153234560 y', 'RRN|possible|3701153234560'),
    @('RRN+ full-width digits and hyphen', '\uFF13\uFF17\uFF10\uFF11\uFF11\uFF15\uFF0D\uFF13\uFF12\uFF13\uFF14\uFF15\uFF16\uFF14', 'RRN|certain|\uFF13\uFF17\uFF10\uFF11\uFF11\uFF15\uFF0D\uFF13\uFF12\uFF13\uFF14\uFF15\uFF16\uFF14'),
    @('RRN+ spaces around the hyphen', '370115 - 3234564', 'RRN|certain|370115 - 3234564'),
    @('RRN+ not lowered after an order-number word', '{order} 370115-3234564', 'RRN|certain|370115-3234564'),
    @('RRN- month 13', '371315-3234564'),
    @('RRN- day 32', '370132-3234564'),
    @('RRN- 29 February in a common year (2037)', '370229-3234564'),
    @('RRN- 29 February 1900', '000229-1234567'),
    @('RRN- second part too long', '370115-32345678'),
    @('RRN- first part too long', '1370115-3234564'),
    @('RRN- part of a longer hyphen number', '12-370115-3234564-9'),
    # ---- FRN
    @('FRN+ century digit 7', '{frn} 370115-7234567', 'FRN|certain|370115-7234567'),
    @('FRN+ century digit 8, checksum wrong', '480229-8123450', 'FRN|certain|480229-8123450'),
    @('FRN+ century digits 5 and 6', '000101-5234567, 000101-6234567', 'FRN|certain|000101-5234567', 'FRN|certain|000101-6234567'),
    @('FRN+ joined, checksum ok', '3701157234567', 'FRN|certain|3701157234567'),
    @('FRN+ joined, checksum wrong, no context is possible', '3701157234561', 'FRN|possible|3701157234561'),
    @('FRN+ joined, checksum wrong, context', '{frn} 3701157234561', 'FRN|certain|3701157234561'),
    @('FRN+ not lowered after a document-number word', '{doc} 370115-7234567', 'FRN|certain|370115-7234567'),
    @('FRN- month 00', '370015-7234567'),
    @('FRN- day 31 in April', '370431-7234567'),
    @('FRN- day 00', '370100-7234567'),
    @('FRN- six digits after the hyphen', '370115-723456'),
    @('FRN- longer hyphen number', '370115-7234567-01'),
    # ---- CARD
    @('CARD+ 4-4-4-4 hyphen', '4111-1111-1111-1111', 'CARD|certain|4111-1111-1111-1111'),
    @('CARD+ 4-4-4-4 space, expiry after it', '5555 5555 5555 4444 12/39', 'CARD|certain|5555 5555 5555 4444'),
    @('CARD+ a number in front of a space-separated card', '1234 4111 1111 1111 1111', 'CARD|certain|4111 1111 1111 1111'),
    @('CARD+ Amex 4-6-5', '3782-822463-10005', 'CARD|certain|3782-822463-10005'),
    @('CARD+ joined with context', '{card} 6011111111111117', 'CARD|certain|6011111111111117'),
    @('CARD+ joined without context is possible', 'a 6011111111111117 b', 'CARD|possible|6011111111111117'),
    @('CARD+ 13 digits with context', 'card no: 4222222222222', 'CARD|certain|4222222222222'),
    @('CARD+ 19 digits with context', 'card: 6205500000000000004', 'CARD|certain|6205500000000000004'),
    @('CARD+ 19 digits grouped', '6205-5000-0000-0000-004', 'CARD|certain|6205-5000-0000-0000-004'),
    @('CARD+ grouped, Luhn fails, context is possible', '{card} 4111-1111-1111-1112', 'CARD|possible|4111-1111-1111-1112'),
    @('CARD- grouped, Luhn fails, no context', '4111-1111-1111-1112'),
    @('CARD- joined, Luhn fails, context', '{card} 4111111111111112'),
    @('CARD- 20 digits', '41111111111111111111'),
    @('CARD- longer hyphen number', '4111-1111-1111-1111-1111-1'),
    @('CARD- joined after a waybill word drops out', '{waybill} 4111111111111111'),
    @('CARD- decimal fraction', '0.4111111111111111'),
    # ---- BRN
    @('BRN+ 3-2-5', '001-23-45673', 'BRN|certain|001-23-45673'),
    @('BRN+ 3-2-5 with dots', '012.34.56782', 'BRN|certain|012.34.56782'),
    @('BRN+ 3-2-5 with spaces', '050 11 22330', 'BRN|certain|050 11 22330'),
    @('BRN+ joined with context', '{biz}: 0998877661', 'BRN|certain|0998877661'),
    @('BRN+ English context', 'business no. 1002003004', 'BRN|certain|1002003004'),
    @('BRN+ checksum wrong, context is possible', '{biz} 001-23-45670', 'BRN|possible|001-23-45670'),
    @('BRN- checksum wrong, no context', '001-23-45670'),
    @('BRN- joined, no context', '1002003004'),
    @('BRN- joined, checksum wrong, context', '{biz} 1002003005'),
    @('BRN- longer hyphen number', '001-23-45673-01'),
    @('BRN- 3-2-6', '001-23-456731'),
    # ---- EMAIL
    @('EMAIL+ plain', 'student.test{at}example.com', 'EMAIL|certain|student.test{at}example.com'),
    @('EMAIL+ Korean on both sides', '{contact}student.test{at}example.com{is}', 'EMAIL|certain|student.test{at}example.com'),
    @('EMAIL+ tag, long domain, end of sentence', 'to a+b_c{at}mail.example.co.kr.', 'EMAIL|certain|a+b_c{at}mail.example.co.kr'),
    @('EMAIL+ (at)', 'kim(at)example.com', 'EMAIL|certain|kim(at)example.com'),
    @('EMAIL+ [at] with spaces', 'kim [AT] example.org', 'EMAIL|certain|kim [AT] example.org'),
    @('EMAIL+ full-width at sign', 'kim{fwat}example.net', 'EMAIL|certain|kim{fwat}example.net'),
    @('EMAIL+ upper case, brackets', '<STUDENT{at}EXAMPLE.COM>', 'EMAIL|certain|STUDENT{at}EXAMPLE.COM'),
    @('EMAIL+ digits in front of the sign beat the phone', '01001234567{at}example.com', 'EMAIL|certain|01001234567{at}example.com'),
    @('EMAIL+ not lowered after an order-number word', '{order} kim{at}example.com', 'EMAIL|certain|kim{at}example.com'),
    @('EMAIL- handle only', 'follow {at}student'),
    @('EMAIL- no dot in the domain', 'root{at}localhost'),
    @('EMAIL- package version', 'react{at}18.2.0'),
    @('EMAIL- image scale suffix', 'icon{at}2x.png'),
    @('EMAIL- word at', 'look at example.com'),
    # ---- PHONE
    @('PHONE+ mobile hyphen', '010-0123-4567', 'PHONE|certain|010-0123-4567'),
    @('PHONE+ mobile joined, Korean attached', '{tel}01001234567{to}', 'PHONE|certain|01001234567'),
    @('PHONE+ mobile dots', '010.0123.4567', 'PHONE|certain|010.0123.4567'),
    @('PHONE+ mobile spaces', '010 0123 4567', 'PHONE|certain|010 0123 4567'),
    @('PHONE+ mobile old prefix, 3-3-4', '011-012-3456', 'PHONE|certain|011-012-3456'),
    @('PHONE+ one separator only', '010-01234567', 'PHONE|certain|010-01234567'),
    @('PHONE+ Seoul', '02-012-3456', 'PHONE|certain|02-012-3456'),
    @('PHONE+ area code in brackets', 'T (031) 012-3456', 'PHONE|certain|(031) 012-3456'),
    @('PHONE+ area code and closing bracket', '02)0123-4567', 'PHONE|certain|02)0123-4567'),
    @('PHONE+ 070, 080, 050x', '070-0123-4567 / 080-012-3456 / 0505-012-3456', 'PHONE|certain|070-0123-4567', 'PHONE|certain|080-012-3456', 'PHONE|certain|0505-012-3456'),
    @('PHONE+ +82', '+82 10-0123-4567', 'PHONE|certain|+82 10-0123-4567'),
    @('PHONE+ +82 joined', '+821001234567', 'PHONE|certain|+821001234567'),
    @('PHONE+ 82- and +82-(0)', '82-10-0123-4567, +82-(0)2-012-3456', 'PHONE|certain|82-10-0123-4567', 'PHONE|certain|+82-(0)2-012-3456'),
    @('PHONE+ service number is possible', '1588-0123', 'PHONE|possible|1588-0123'),
    @('PHONE+ joined area number with context is possible', '{tel} 0310123456', 'PHONE|possible|0310123456'),
    @('PHONE+ en dash and spaces', '010 \u2013 0123 \u2013 4567', 'PHONE|certain|010 \u2013 0123 \u2013 4567'),
    @('PHONE+ minus sign, hyphen variants', '010\u22120123\u20114567 010\u20100123\u20144567', 'PHONE|certain|010\u22120123\u20114567', 'PHONE|certain|010\u20100123\u20144567'),
    @('PHONE+ no-break and ideographic space', '010\u00A00123\u30004567', 'PHONE|certain|010\u00A00123\u30004567'),
    @('PHONE+ full-width digits', '\uFF10\uFF11\uFF10-\uFF10\uFF11\uFF12\uFF13-\uFF14\uFF15\uFF16\uFF17', 'PHONE|certain|\uFF10\uFF11\uFF10-\uFF10\uFF11\uFF12\uFF13-\uFF14\uFF15\uFF16\uFF17'),
    @('PHONE+ list number in front', '1. 010-0123-4567\n2 010-0123-4568', 'PHONE|certain|010-0123-4567', 'PHONE|certain|010-0123-4568'),
    @('PHONE+ a two-digit number in front of a spaced phone', '02 010 0123 4567', 'PHONE|certain|010 0123 4567'),
    @('PHONE- joined area number without context', '0310123456'),
    @('PHONE- longer hyphen number', '2024-010-0123-4567'),
    @('PHONE- longer hyphen number behind', '010-0123-4567-89'),
    @('PHONE- 12 digits', '010012345678'),
    @('PHONE- unknown prefix', '013-0123-4567'),
    @('PHONE- service number after an order-number word drops out', '{order} 1588-0123'),
    # ---- ACCT
    @('ACCT+ bank name in the line', '{shinhan} 110-012-345678', 'ACCT|certain|110-012-345678'),
    @('ACCT+ bank name behind', '110-012-345678 ({shinhan})', 'ACCT|certain|110-012-345678'),
    @('ACCT+ short bank name right in front', '{kookmin} 012345-01-012345', 'ACCT|certain|012345-01-012345'),
    @('ACCT+ four groups', '{nonghyup} 301-0123-4567-01', 'ACCT|certain|301-0123-4567-01'),
    @('ACCT+ English context', 'bank account 100-200-300400', 'ACCT|certain|100-200-300400'),
    @('ACCT+ joined with context is possible', '{acct} 110012345678', 'ACCT|possible|110012345678'),
    @('ACCT+ spaces as separators', '{acct} 110 012 345678', 'ACCT|certain|110 012 345678'),
    @('ACCT- no context', '110-012-345678'),
    @('ACCT- one hyphen', '{acct} 1002-012345678'),
    @('ACCT- 9 digits', '{acct} 110-01-2345'),
    @('ACCT- joined, no context', '110012345678'),
    @('ACCT- context in another line only', '{shinhan} {meet} 1.\n\n110-012-345678'),
    @('ACCT- 17 digits', '{acct} 11001234567890123'),
    # ---- PR-03 context through a table
    @('PR-03 csv header, comma', '{name},{acct},{memo}\n{kim},110012345678,ok\n{kim},110-012-345679,ok', 'ACCT|possible|110012345678', 'ACCT|certain|110-012-345679'),
    @('PR-03 csv header: only its own column', '{name},{acct},{memo}\n{kim},x,110-012-345678'),
    @('PR-03 csv quoted comma before the column', '{name},{addr},{acct}\n{kim},"{seoul}",110-012-345678', 'ACCT|certain|110-012-345678'),
    @('PR-03 csv quoted header, CRLF', '"{name}","{card}"\r\n"{kim}","6011111111111117"', 'CARD|certain|6011111111111117'),
    @('PR-03 tab header under a title line', '{title}\n{name}\t{biz}\n{kim}\t1002003004', 'BRN|certain|1002003004'),
    @('PR-03 line above holds the field name', '{card}\n6011111111111117', 'CARD|certain|6011111111111117'),
    @('PR-03 more than 40 characters away is not context', '{card} aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa 6011111111111117', 'CARD|possible|6011111111111117'),
    @('PR-03 a word inside a longer English word is not context', 'hotel cardinal 6011111111111117', 'CARD|possible|6011111111111117'),
    # ---- PR-04
    @('PR-04 mobile after an order number word', '{order}: 010-0123-4567', 'PHONE|possible|010-0123-4567'),
    @('PR-04 card after an invoice word', '{invoice} 4111-1111-1111-1111', 'CARD|possible|4111-1111-1111-1111'),
    @('PR-04 business number after a contract word', '{contract} 001-23-45673', 'BRN|possible|001-23-45673'),
    @('PR-04 part number, English order no', '{part} 010-0123-4567 / order no. 010-0123-4568', 'PHONE|possible|010-0123-4567', 'PHONE|possible|010-0123-4568'),
    @('PR-04 the word must be right in front', '{order} A1, 010-0123-4567', 'PHONE|certain|010-0123-4567'),
    @('PR-04 a context word keeps the tier', '{tel}({order}) 010-0123-4567, {card} {order} 4111-1111-1111-1111', 'PHONE|certain|010-0123-4567', 'CARD|certain|4111-1111-1111-1111'),
    @('PR-04 other kinds of numbers: member, customer, receipt', '{member} 010-0123-4567 {customer}: 010-0123-4568 {receipt} 001-23-45673', 'PHONE|possible|010-0123-4567', 'PHONE|possible|010-0123-4568', 'BRN|possible|001-23-45673'),
    @('PR-04 other kinds of numbers: corporation, booking', '{corp} 010-0123-4567 {corp2} 010-0123-4568 {booking} 010-0123-4569', 'PHONE|possible|010-0123-4567', 'PHONE|possible|010-0123-4568', 'PHONE|possible|010-0123-4569'),
    @('PR-04 other kinds of numbers: staff, student, vehicle', '{staff} 010-0123-4567 {student} 010-0123-4568 {car} 010-0123-4569', 'PHONE|possible|010-0123-4567', 'PHONE|possible|010-0123-4568', 'PHONE|possible|010-0123-4569'),
    @('PR-04 other kinds of numbers: English', 'member no. 010-0123-4567 / customer id: 010-0123-4568 / employee number 010-0123-4569', 'PHONE|possible|010-0123-4567', 'PHONE|possible|010-0123-4568', 'PHONE|possible|010-0123-4569'),
    @('PR-04 a longer word that only contains one of them is not a counter word', '{office} 010-0123-4567', 'PHONE|certain|010-0123-4567'),
    @('PR-04 the identity number is not lowered by the new words', '{member} 370115-3234564', 'RRN|certain|370115-3234564'),
    # ---- PR-04 through the header of a table column
    @('PR-04 csv header lowers the column, not its neighbour', '{name},{member},{memo}\n{kim},010-0123-4567,010-0123-4568', 'PHONE|possible|010-0123-4567', 'PHONE|certain|010-0123-4568'),
    @('PR-04 csv header: a joined card number drops out', '{name},{receipt}\n{kim},6011111111111117'),
    @('PR-04 csv header, English, tab, quoted, CRLF', 'name\t"order no"\r\nkim\t"4111-1111-1111-1111"\r\nlee\t010-0123-4567', 'CARD|possible|4111-1111-1111-1111', 'PHONE|possible|010-0123-4567'),
    @('PR-04 csv header: a word in another cell does not help', '{memo},{customer}\n{card},4111-1111-1111-1111\n{tel},010-0123-4567', 'CARD|possible|4111-1111-1111-1111', 'PHONE|possible|010-0123-4567'),
    @('PR-04 csv header: a word in the own cell or the header does', '{name},{member}\n{kim},{tel} 010-0123-4567\n\n{name},{member}({tel})\n{kim},010-0123-4568', 'PHONE|certain|010-0123-4567', 'PHONE|certain|010-0123-4568'),
    @('PR-04 csv header does not lower RRN and EMAIL', '{name},{member}\n{kim},370115-3234564\n{kim},kim{at}example.com', 'RRN|certain|370115-3234564', 'EMAIL|certain|kim{at}example.com'),
    # ---- ACCT in a table: own cell and own header only
    @('ACCT csv: a bank name in another cell does not make a member number an account', '{name},{bank},{member}\n{kim},{shinhan},110-012-345678\n{kim},{shinhan},110012345678'),
    @('ACCT csv: nor under a neutral header', '{name},{bank},{memo}\n{kim},{shinhan},110-012-345678'),
    @('ACCT csv: member number and account side by side', '{member},{bank},{acct}\n110-012-345677,{shinhan},110-012-345678', 'ACCT|certain|110-012-345678'),
    @('ACCT csv: the bank name in the own cell counts', '{name},{memo}\n{kim},{shinhan} 110-012-345678\n{kim},110-012-345679 {kookmin}{bank}', 'ACCT|certain|110-012-345678', 'ACCT|certain|110-012-345679'),
    @('ACCT prose with commas is not a table', '{kim}, {meet}\n{shinhan}, 110-012-345678', 'ACCT|certain|110-012-345678'),
    @('ACCT rows without a header keep the whole line', '{kim},{shinhan},110-012-345678\n{kim},{shinhan},110-012-345679', 'ACCT|certain|110-012-345678', 'ACCT|certain|110-012-345679'),
    @('PR-03 a number in the header line does not hide the header from the rows', '{acct} 110-012-345678,{card}\n{kim},6011111111111117', 'ACCT|certain|110-012-345678', 'CARD|certain|6011111111111117'),
    @('PR-03 the header is found no matter which number type asks first', '{biz},{card}\n001-23-45670,x', 'BRN|possible|001-23-45670'),
    # ---- PR-05
    @('PR-05 dates and times', '2037-01-15 10:30:00, 2037.01.15 / 20370115 / 37-01-15 / 20370115103000'),
    @('PR-05 dates in a line with an account word', '{acct} {date} 2037-01-15 10:30, 2037-01-15 - 2037-02-15, 20370115103000'),
    @('PR-05 amounts', '{acct2} {amount} 1234567890{won}, 1,234,567,890,120{won}, \u20A91234567890'),
    @('PR-05 IP addresses', '{shinhan} {server} 198.51.100.200, 203.0.113.140'),
    @('PR-05 version numbers', '{ver} 10.0.26200.6899, v1.23.456.7890, {ver} 010.0123.4567, {shinhan} {ver} 100.200.300400'),
    @('PR-05 year and time ranges', '1592-1598, 1530-1630'),
    # ---- overlap
    @('overlap: phone wins over account at the same length', '{acct2} 010-0123-4567', 'PHONE|certain|010-0123-4567'),
    @('several types, ascending', '{kim} kim{at}example.com 010-0123-4567 370115-3234564 {shinhan} 110-012-345678', 'EMAIL|certain|kim{at}example.com', 'PHONE|certain|010-0123-4567', 'RRN|certain|370115-3234564', 'ACCT|certain|110-012-345678')
)

foreach ($c in $Cases) {
    $c2 = $c
    Invoke-Case ([string]$c2[0]) {
        $expect = @()
        if ($c2.Count -gt 2) { $expect = @($c2[2..($c2.Count - 1)]) }
        Assert-Findings ([string]$c2[1]) $expect
    }
}

Invoke-Case 'at least 5 positive and 5 negative cases for every type' {
    foreach ($t in $TypeRule.Keys) {
        foreach ($sign in @('+', '-')) {
            $n = @($Cases | Where-Object { ([string]$_[0]).StartsWith($t + $sign + ' ') }).Count
            Assert-True ($n -ge 5) ($t + $sign + ' has only ' + $n + ' cases')
        }
    }
}

Invoke-Case 'result shape: exactly the five fields, no value; empty input gives nothing' {
    $r = Invoke-Rd (Expand-Text 'x 010-0123-4567')
    Assert-Equal 'type,start,length,tier,rule_id' (@($r[0].PSObject.Properties | ForEach-Object { $_.Name }) -join ',') 'fields'
    Assert-Equal 0 (Invoke-Rd '').Count 'empty text'
    Assert-Equal 0 (Invoke-Rd "`r`n`t ").Count 'blank text'
}

Invoke-Case 'PR-07 not_checked names and addresses are exposed' {
    if ($global:RdLoadError) { throw $global:RdLoadError }
    Assert-Equal 'name,address' ($PcgRedactNotChecked -join ',') 'constant'
    $s = Invoke-PcgPersonalDataScan -Text 'x'
    Assert-Equal 'name,address' (@($s.not_checked) -join ',') 'scan result'
    Assert-Equal $false $s.truncated 'not truncated'
}

Invoke-Case 'PR-06 over the limit: truncated, no exception, the part inside the limit is still searched' {
    if ($global:RdLoadError) { throw $global:RdLoadError }
    Assert-Equal 10000000 $PcgRedactMaxChars 'limit constant'
    $line = ('lorem ipsum dolor sit amet ' * 4) + "`n"
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append("010-0123-4567`n")
    while ($sb.Length -lt $PcgRedactMaxChars) { [void]$sb.Append($line) }
    [void]$sb.Append("010-0123-4568`n")
    $big = $sb.ToString()
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $s = Invoke-PcgPersonalDataScan -Text $big
    Write-Host ('METRIC over_limit_seconds=' + [Math]::Round($sw.Elapsed.TotalSeconds, 2))
    Assert-Equal $true $s.truncated 'truncated'
    Assert-Equal 1 @($s.findings).Count 'findings inside the limit'
    $warn = @()
    $r = @(Find-PcgPersonalData -Text $big -WarningVariable warn -WarningAction SilentlyContinue)
    Assert-Equal 1 $r.Count 'array form'
    Assert-Equal 1 @($warn).Count 'array form warns about the cut'
}

function New-RdText {
    # About 1 MB. Dense = every line is a customer record; otherwise one record per 40 lines of prose.
    param([bool]$Dense)
    $rec = Expand-Text '{kim},370115-3234564,010-0123-4567,student{at}example.com,4111-1111-1111-1111,{shinhan} 110-012-345678,001-23-45673'
    $prose = Expand-Text '{meet} {memo} 2037-01-15 10:30 {amount} 1,234,500{won} plain words and more plain words'
    $sb = New-Object System.Text.StringBuilder
    $i = 0
    while ($sb.Length -lt 1048576) {
        if ($Dense -or (($i % 40) -eq 0)) { [void]$sb.Append($rec) } else { [void]$sb.Append($prose) }
        [void]$sb.Append("`n")
        $i++
    }
    return $sb.ToString()
}

foreach ($dense in @($false, $true)) {
    $d2 = $dense
    Invoke-Case ('PR-06 1 MB within 10 seconds, dense=' + $d2) {
        if ($global:RdLoadError) { throw $global:RdLoadError }
        $t = New-RdText $d2
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        $s = Invoke-PcgPersonalDataScan -Text $t
        $sec = [Math]::Round($sw.Elapsed.TotalSeconds, 2)
        Write-Host ('METRIC mb1_dense=' + $d2 + ' chars=' + $t.Length + ' findings=' + @($s.findings).Count + ' seconds=' + $sec)
        Assert-Equal $false $s.truncated 'no timeout'
        Assert-Equal 0 (@($s.findings).Count % 6) 'six findings per record'
        Assert-True (@($s.findings).Count -ge 600) 'records were found'
        Assert-True ($sec -lt 10) ('took ' + $sec + ' seconds')
    }
}

Invoke-Case 'PR-06 1 MB customer tables within 10 seconds: joined numbers, a counter column' {
    if ($global:RdLoadError) { throw $global:RdLoadError }
    $tables = [ordered]@{
        'joined' = @('{name},{rrn},{tel},{card},{acct},{biz}', '{kim},3701153234564,01001234567,6011111111111117,110012345678,1002003004', 5)
        'counter column' = @('{name},{order},{bank},{acct}', '{kim},010-0123-4567,{shinhan},110-012-345678', 2)
    }
    foreach ($k in $tables.Keys) {
        $head = (Expand-Text $tables[$k][0]) + "`n"
        $row = (Expand-Text $tables[$k][1]) + "`n"
        $n = [int](1048576 / $row.Length)
        $t = $head + ($row * $n)
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        $s = Invoke-PcgPersonalDataScan -Text $t
        $sec = [Math]::Round($sw.Elapsed.TotalSeconds, 2)
        Write-Host ('METRIC table "' + $k + '" findings=' + @($s.findings).Count + ' seconds=' + $sec)
        Assert-Equal ($n * $tables[$k][2]) @($s.findings).Count ($k + ': findings')
        Assert-True ($sec -lt 10) ($k + ' took ' + $sec + ' seconds')
    }
}

Invoke-Case 'PR-06 hostile 1 MB inputs: one long line, digits only, long words, at signs' {
    if ($global:RdLoadError) { throw $global:RdLoadError }
    $n = 1048576
    $at = [string][char]64
    $inputs = [ordered]@{
        'digits' = ('1' * $n); 'letters' = ('a' * $n); 'at signs' = ($at * $n); 'a-at' = (('a' + $at) * ($n / 2))
        'spaced digits' = ('1234 ' * [int]($n / 5)); 'hyphen digits' = ('0123-' * [int]($n / 5)); 'spaces' = (' ' * $n)
        'open quote line' = ('"' + ('a,' * [int]($n / 2)))
    }
    foreach ($k in $inputs.Keys) {
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        [void](Invoke-PcgPersonalDataScan -Text $inputs[$k])
        $sec = [Math]::Round($sw.Elapsed.TotalSeconds, 2)
        Write-Host ('METRIC hostile "' + $k + '" seconds=' + $sec)
        Assert-True ($sec -lt 10) ($k + ' took ' + $sec + ' seconds')
    }
}

Invoke-Case 'PR-06 every regular expression in detect.ps1 has a time limit; a timeout means truncated' {
    if ($global:RdLoadError) { throw $global:RdLoadError }
    $src = [System.IO.File]::ReadAllText($DetectPs1)
    Assert-True (-not [regex]::IsMatch($src, '\[regex\]::|\s-c?i?(match|replace|split|notmatch)\s')) 'a regular expression without a time limit is used'
    $made = [regex]::Matches($src, 'New-Object System\.Text\.RegularExpressions\.Regex\(([^\r\n]*)')
    Assert-True ($made.Count -ge 1) 'regular expressions are created'
    foreach ($m in $made) { Assert-True ($m.Groups[1].Value.Contains('$PcgRedactRegexTimeout')) 'a Regex is created without the limit' }
    # A pattern that backtracks forever stands in for one of the real ones.
    $cfg = Get-PcgRedactConfig
    $saved = $cfg.Email
    try {
        $cfg.Email = New-Object System.Text.RegularExpressions.Regex('^(x+x+)+y', [System.Text.RegularExpressions.RegexOptions]::None, [TimeSpan]::FromMilliseconds(50))
        $Error.Clear()
        $s = Invoke-PcgPersonalDataScan -Text (('x' * 60) + ' 010-0123-4567')
        Assert-Equal $true $s.truncated 'truncated after a timeout'
        Assert-Equal 1 @($s.findings).Count 'the other rules still run'
        Assert-Equal 0 $Error.Count 'no error record that holds the input text is left behind'
    } finally { $cfg.Email = $saved }
}

Invoke-Case 'PR-08 no value in the result, in errors or in any output stream' {
    if ($global:RdLoadError) { throw $global:RdLoadError }
    $secret = '010-0123-4567'
    $all = @(Find-PcgPersonalData -Text ('a ' + $secret) -Verbose -Debug:$false *>&1)
    $dump = ($all | ForEach-Object { ConvertTo-PcgJson $_ }) -join "`n"
    Assert-True ($dump.Length -gt 0) 'something was returned'
    Assert-True (-not $dump.Contains('0123')) 'the result holds the value'
    # Force an internal failure: the message must be fixed text.
    $cfg = Get-PcgRedactConfig
    $saved = $cfg.Digits
    $msg = ''
    try {
        $cfg.Digits = $null
        $Error.Clear()
        try { [void](Invoke-PcgPersonalDataScan -Text ('a ' + $secret)) } catch { $msg = [string]($_ | Out-String) + $_.Exception.ToString() }
        foreach ($e in $Error) { $msg += [string]($e | Out-String) + [string]$e.TargetObject }
    } finally { $cfg.Digits = $saved }
    Assert-True ($msg.Contains('personal data scan failed')) 'an internal failure is reported with the fixed message'
    Assert-True (-not $msg.Contains('0123')) 'the error text holds the value'
}

Invoke-Case 'rule file: eleven rules, all fields, ko and en, no overlap with the engine table' {
    $o = ConvertFrom-Json -InputObject ([System.IO.File]::ReadAllText($RulesPath))
    Assert-Equal '1' $o.schema_version 'schema_version'
    $ids = @($o.rules | ForEach-Object { [string]$_.rule_id })
    $expected = @($TypeRule.Values) + @('P-NAME-01', 'P-NAME-02', 'P-NAME-03', 'P-ADDR-01', 'P-ADDR-02')
    Assert-Equal (($expected | Sort-Object) -join ',') (($ids | Sort-Object) -join ',') 'rule ids'
    foreach ($r in $o.rules) {
        Assert-Equal 'rule_id,severity,title,why,learn_more,attack_ref,patterns,source_license,since' (@($r.PSObject.Properties | ForEach-Object { $_.Name }) -join ',') ('fields of ' + $r.rule_id)
        Assert-True (@('info', 'caution', 'danger') -ccontains $r.severity) ('severity of ' + $r.rule_id)
        foreach ($t in @($r.title.ko, $r.title.en, $r.why.ko, $r.why.en, $r.source_license)) { Assert-True (-not [string]::IsNullOrWhiteSpace($t)) ('empty text in ' + $r.rule_id) }
        Assert-True (@($r.learn_more).Count -ge 1) ('learn_more of ' + $r.rule_id)
        foreach ($l in $r.learn_more) { Assert-True ($l.url.StartsWith('https://')) ('url of ' + $r.rule_id) }
    }
}

Invoke-Case 'context list: every group has ko and en words, no blank word' {
    $o = ConvertFrom-Json -InputObject ([System.IO.File]::ReadAllText($ListPath))
    Assert-Equal '1' $o.schema_version 'schema_version'
    Assert-Equal 'RRN,FRN,CARD,BRN,PHONE,ACCT,BANK,BANK_SHORT,BANK_COMMON,NEGATIVE,VERSION,NAME_STRONG,NAME_WORD,ROLE,ADDRESS_FIELD,ADDRESS_WORD,QUALIFIER,FIELD_LABEL,NAME_SUFFIX,TITLE,AFFILIATION,NAME_STOP,NO_VALUE,HEAD_WORD,SURNAME,SURNAME_RARE' (@($o.items | ForEach-Object { $_.group }) -join ',') 'groups'
    foreach ($i in $o.items) {
        foreach ($w1 in @($i.ko)) { Assert-True (([int]$w1[0] -ge 0xAC00) -and ([int]$w1[0] -le 0xD7A3)) ($i.group + ' ko has a word that does not start with Hangul') }
        foreach ($w1 in @($i.en)) { Assert-True ($w1 -cmatch '^[a-z]') ($i.group + ' en has a word that does not start with a-z') }
        foreach ($l in @('ko', 'en')) {
            if (($l -ceq 'en') -and (@('NAME_SUFFIX', 'HEAD_WORD', 'SURNAME', 'SURNAME_RARE') -ccontains $i.group)) { continue }
            Assert-True (@($i.$l).Count -ge 1) ($i.group + ' ' + $l + ' is empty')
            foreach ($w1 in @($i.$l)) { Assert-True (-not [string]::IsNullOrWhiteSpace($w1)) ($i.group + ' ' + $l + ' has a blank word') }
        }
    }
}

Invoke-Case 'detect.ps1 is pure ASCII' {
    $bad = @([System.IO.File]::ReadAllBytes($DetectPs1) | Where-Object { $_ -gt 0x7F }).Count
    Assert-Equal 0 $bad 'non-ASCII bytes'
}

Complete-Tests
