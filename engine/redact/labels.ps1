# labels.ps1 - what a field label says, and what looks like a name (PN-05..PN-19, Windows PowerShell 5.1).
#
#   Get-PcgRedactLabel      a cell or the text in front of a colon -> kinds, '' for a value. The whole text must be a
#                           label: a known word, or role / qualifier words followed by one. "Bank Street 12" or
#                           "counselling team" merely contain such words and are values.
#   Test-PcgRedactHeading   does a word nobody listed look like the name of a field ("reason for applying")?
#   Get-PcgRedactNameParts  where in a value a name stands, and whether nothing else but titles stands around it
#   Add-PcgRedactName       remembers a name for the search in the whole document
#
# Kinds, joined with '+': NAME (strong: the value is a name, all of it), ROLE (somebody, the value may be a sentence),
# ADDR, PHONE, ACCT, RRN, CARD, BRN, COUNTER (another kind of number), OTHER (any other field).
# Names live in the run state only. This file must stay pure ASCII; all words are in rules\lists\pii-context.json.
# Dot-source mask.ps1 first.

$script:PcgRedactFieldConfig = $null
$PcgRedactNumberKinds = @('PHONE', 'ACCT', 'RRN', 'CARD', 'BRN')
# , middle dots / ; & ideographic comma, line end, and the stand-in for a line end inside a cell
$PcgRedactNameBreaks = [char[]]@(0x2C, 0x00B7, 0x30FB, 0x318D, 0x2F, 0x3B, 0x26, 0x3001, 10, 13, 0x201A)
$PcgRedactEdges = [char[]]@(1, 9, 10, 13, 32, 34, 0xA0, 0x3000, 0x2A, 0x5F, 0x7E, 0x60, 0x201C, 0x201D, 0x2018, 0x2019)

$PcgRedactFold = @{}
foreach ($c in @(0x2018, 0x2019, 0x02BC, 0x2032, 0xFF07, 0x00B4, 0x60)) { $PcgRedactFold[[char]$c] = [char]0x27 }
foreach ($c in @(0x2010, 0x2011, 0x2012, 0x2013, 0x2212, 0xFF0D)) { $PcgRedactFold[[char]$c] = [char]0x2D }
foreach ($c in @(0xA0, 0x3000, 0x2002, 0x2003, 0x2007, 0x2009, 0x202F)) { $PcgRedactFold[[char]$c] = [char]0x20 }
$PcgRedactFoldAny = [char[]]@($PcgRedactFold.Keys)

function Join-PcgRedactWords {
    # Alternation, longest first, so "vice director" wins over "director".
    param([string[]]$Words)
    return (@($Words | Sort-Object -Unique | Sort-Object -Property Length -Descending | ForEach-Object { [System.Text.RegularExpressions.Regex]::Escape($_.Replace(' ', '').ToLowerInvariant()) }) -join '|')
}

function Join-PcgRedactSpaced {
    # The same with any number of blanks between the letters: "present  residence" as people set it (PN-15).
    param([string[]]$Words)
    return (@($Words | ForEach-Object { $_.Replace(' ', '') } | Sort-Object -Unique | Sort-Object -Property Length -Descending | ForEach-Object { @($_.ToCharArray() | ForEach-Object { [System.Text.RegularExpressions.Regex]::Escape([string]$_) }) -join '[ \u00A0\u3000]*' }) -join '|')
}

function Get-PcgRedactFieldConfig {
    if ($null -ne $script:PcgRedactFieldConfig) { return $script:PcgRedactFieldConfig }
    $lists = @{}
    $both = @{}
    foreach ($item in (Get-PcgList -FileName 'pii-context.json')) {
        $lists[[string]$item.group] = $item
        $both[[string]$item.group] = @($item.ko) + @($item.en)
    }
    $cfg = @{ Exact = @{}; Stop = @{}; Title = @{}; Cache = @{}; Forms = @() }

    # --- labels: single words by look-up, combinations by expression
    foreach ($pair in @(@('FIELD_LABEL', 'OTHER'), @('NAME_STRONG', 'NAME'), @('ADDRESS_FIELD', 'ADDR'), @('ROLE', 'ROLE'))) {
        foreach ($w in $both[$pair[0]]) { $cfg.Exact[$w.Replace(' ', '').ToLowerInvariant()] = $pair[1] }
    }
    # "emergency contact" is a number, a person, or both
    foreach ($w in $both['ROLE']) { if ($both['PHONE'] -ccontains $w) { $cfg.Exact[$w.Replace(' ', '').ToLowerInvariant()] = 'PHONE+ROLE' } }
    $cfg.Qualifier = @{}
    foreach ($w in $both['QUALIFIER']) { $cfg.Qualifier[$w.ToLowerInvariant()] = $true }
    $role = Join-PcgRedactWords $both['ROLE']
    # What may stand in front (PN-15): roles and qualifying words, each also with an honorific and "of"
    # ("the guardian's", "party A's"), several in a row.
    $front = '(?:(?:' + $role + '|' + (Join-PcgRedactWords $both['QUALIFIER']) + ')(?:\uB2D8|\uBD84)?\uC758?)'
    $no = '(?:\uBC88\uD638|\uBC88|\uC815\uBCF4|number|no)?[0-9]{0,2}'
    $words = @($both['NAME_WORD'] | Where-Object { $_.Length -gt 1 })
    $cfg.Forms = @(
        @('NAME', (New-PcgRedactRegex ('^' + $front + '+(?:' + (Join-PcgRedactWords $words) + ')(?:\uB780)?[0-9]?$'))),
        # Two of the words for "name" are said of persons only, whoever stands in front ("consenting party's name").
        @('NAME', (New-PcgRedactRegex '^[\uAC00-\uD7A3]{1,12}(?:\uC131\uBA85|\uC131\uD568)[0-9]?$')),
        @('NAME', (New-PcgRedactRegex '^[\uAC00-\uD7A3]{1,6}(?:\uC790|\uC778)\uBA85[0-9]?$')),
        # "student" + "name" in one syllable: only behind a person, "office" + the same syllable is no person
        @('NAME', (New-PcgRedactRegex ('^(?:(?:' + $role + ')\uB2D8?)+\uBA85[0-9]?$'))),
        @('ADDR', (New-PcgRedactRegex ('^' + $front + '+(?:' + (Join-PcgRedactWords $both['ADDRESS_WORD']) + ')[0-9]?$'))),
        # guardian(s), attendee list, tenant 2, party A's person in charge
        @('ROLE', (New-PcgRedactRegex ('^' + $front + '*(?:' + (Join-PcgRedactWords (@($both['ROLE'] | Where-Object { $_.Length -gt 1 }))) + ')(?:\uB4E4|\uB2D8|\uB780|\uBA85\uB2E8|\uBA85\uBD80|list|s)?[0-9]?$')))
    )
    foreach ($kind in $PcgRedactNumberKinds) {
        $words = $both[$kind]
        if ($kind -ceq 'RRN') { $words = $both['RRN'] + $both['FRN'] }
        $any = Join-PcgRedactWords (@($words | ForEach-Object { $_.Replace('.', '') }))
        $cfg.Forms += , @($kind, (New-PcgRedactRegex ('^' + $front + '*(?:' + $any + ')+' + $no + '$')))
    }
    $cfg.Forms += , @('COUNTER', (New-PcgRedactRegex ('^' + $front + '*(?:' + (Join-PcgRedactWords (@($both['NEGATIVE']) + @($both['VERSION']))) + ')' + $no + '$')))
    # Words without which a combination cannot be a label: tells most values apart at once.
    $hint = @($both['NAME_WORD']) + @($both['ADDRESS_WORD']) + @($both['RRN']) + @($both['FRN']) + @($both['CARD']) + @($both['BRN']) + @($both['PHONE']) + @($both['ACCT']) + @($both['NEGATIVE']) + @($both['VERSION']) + @($both['ROLE'])
    $cfg.Hint = New-PcgRedactRegex ('(?:' + (Join-PcgRedactWords (@($hint | ForEach-Object { $_.Replace('.', '') } | Where-Object { ($_.Length -gt 1) -or ($_ -ceq [string][char]0xBA85) }))) + ')') -IgnoreCase
    # A line in which none of these stands has no name or address field, whatever colons it has.
    $fields = @($both['NAME_STRONG']) + @($both['NAME_WORD']) + @($both['ROLE']) + @($both['ADDRESS_FIELD']) + @($both['ADDRESS_WORD'])
    $cfg.FieldHint = New-PcgRedactRegex ('(?:' + (Join-PcgRedactWords (@($fields | Where-Object { $_.Length -gt 1 }))) + ')|[\uAC11\uC744\uBCD1\uC815\uBA85][^\p{L}\p{Nd}]{0,3}[:\uFF1A=]') -IgnoreCase
    $cfg.Paren = New-PcgRedactRegex '\([^()]*\)|\[[^\[\]]*\]|\uFF08[^\uFF08\uFF09]*\uFF09|<[^<>]*>|\u3010[^\u3010\u3011]*\u3011'
    $cfg.NotWord = New-PcgRedactRegex '[^\p{L}\p{Nd}/]'
    # Several labels in one cell: "name / phone", "name and phone", one per line.
    $cfg.And = New-PcgRedactRegex '[/,&+\n\r\u00B7\u30FB\u318D\u201A\u3001]|(?<=[\uAC00-\uD7A3)])[ \u00A0]*\uBC0F[ \u00A0]*(?=[\uAC00-\uD7A3])|(?<=\w)[ \u00A0]+(?:and|or|\uB610\uB294|\uD639\uC740)[ \u00A0]+(?=\w)' -IgnoreCase
    # "Please enter your name" as the heading of a form's answers (PN-24)
    $cfg.Ask = New-PcgRedactRegex '^(.{2,40}?)[ \u00A0]*(?:\uC744|\uB97C)?[ \u00A0]*(?:\uC815\uD655\uD788|\uBAA8\uB450|\uAF2D)?[ \u00A0]*(?:\uC801\uC5B4|\uC785\uB825\uD574|\uC785\uB825\uD558\uC5EC|\uC785\uB825|\uC368|\uAE30\uC7AC\uD574|\uAE30\uC785\uD574|\uC791\uC131\uD574|\uC54C\uB824|\uB0A8\uACA8)[ \u00A0]*(?:\uC8FC\uC138\uC694|\uC8FC\uC2ED\uC2DC\uC624|\uC8FC\uC2DC\uAE30 ?\uBC14\uB78D\uB2C8\uB2E4|\uBC14\uB78D\uB2C8\uB2E4|\uD558\uC138\uC694)[.!]?$'
    # In front of a label: bullets, numbering, and the mark of a party ([A], <B>, (1), a., "A" in Korean counting).
    $cfg.Lead = New-PcgRedactRegex '^(?:[^\p{L}\p{Nd}(\[<\u3010\uFF08]+|[\[<(\u3010\uFF08][^\])>\u3011\uFF09]{1,6}[\])>\u3011\uFF09]|[0-9]{1,3}[.)]|[A-Za-z\uAC00-\uD7A3][.)]|[\uAC11\uC744\uBCD1\uC815][ \u00A0]+)*'
    $cfg.Special = [char[]]'()[]<>*:/.-_'
    $cfg.Special += [char[]]@(0xFF08, 0x3010, 0x25A0, 0x25CF, 0x203B, 0xFF1A, 0xB7, 10, 0x201A, 0x2B, 0x26)
    $cfg.HasWord = New-PcgRedactRegex '[\p{L}\p{Nd}]'
    # A cell with something in it; U+25A1 stands for a marker (Hide-PcgRedactMarkers), so a masked value still is one.
    $cfg.Filled = New-PcgRedactRegex '[\p{L}\p{Nd}\u25A1]'
    $cfg.HasDigits = New-PcgRedactRegex '[0-9]{3}'
    $cfg.NoName = New-PcgRedactRegex '^[^\p{L}]*$|@'
    $cfg.HasLatin = New-PcgRedactRegex '[A-Za-z]'

    # --- names
    $one = @($lists['SURNAME'].ko | Where-Object { $_.Length -eq 1 }) -join ''
    $two = @($lists['SURNAME'].ko | Where-Object { $_.Length -gt 1 }) -join '|'
    $cfg.Compound = New-PcgRedactRegex ('^(?:' + $two + ')')
    $cfg.Person = New-PcgRedactRegex ('^(?:(?:' + $two + ') ?[\uAC00-\uD7A3]{1,2}|[' + $one + '][\uAC00-\uD7A3]{1,3}|[' + $one + '] [\uAC00-\uD7A3]{2}|[' + $one + '](?: [\uAC00-\uD7A3]){1,3})$')
    # Rare surnames begin many everyday words, so only names of three syllables count (PN-21), and none with the ending
    # of a place, a trade or a thing.
    $rare = @($lists['SURNAME_RARE'].ko) -join ''
    $cfg.Rare = New-PcgRedactRegex ('^[' + $rare + '](?:[\uAC00-\uD7A3]{2}| [\uAC00-\uD7A3]{2}| [\uAC00-\uD7A3] [\uAC00-\uD7A3])$')
    $cfg.RareEnd = New-PcgRedactRegex '[\uC2E4\uC18C\uC810\uCC98\uAD6D\uC7A5\uBB3C\uD488\uB8CC\uC5C5\uC911\uC0AC\uAE30\uBC95\uCC45\uD45C\uC11C\uC0DD\uC790\uAD00\uBC18\uC5ED\uC6A9\uC2DD\uC810\uBC88\uB2E8\uC801\uD68C\uD559\uC77C]$'
    # quick look: is there anything in a text that could be a Korean name?
    $cfg.PersonAny = New-PcgRedactRegex ('(?<![\uAC00-\uD7A3])(?:[' + $one + $rare + '][\uAC00-\uD7A3]{1,8}|(?:' + $two + ') ?[\uAC00-\uD7A3]{1,8}|[' + $one + $rare + '] [\uAC00-\uD7A3]{1,2})(?![\uAC00-\uD7A3])')
    $cfg.Latin = New-PcgRedactRegex "^[A-Z][A-Za-z.'-]*(?: [A-Z][A-Za-z.'-]*){1,4}$"
    # Banks stand beside names in "account holder" fields; ordinary words of work are no names either (PN-18).
    foreach ($group in @('NAME_STOP', 'NO_VALUE', 'BANK', 'BANK_SHORT', 'BANK_COMMON', 'HEAD_WORD')) { foreach ($w in $both[$group]) { $cfg.Stop[$w.Replace(' ', '').ToLowerInvariant()] = $true } }
    # What stands in a field that has no value, and what may stand beside a name without being one.
    $cfg.Empty = @{}
    foreach ($group in @('NO_VALUE', 'BANK', 'BANK_SHORT', 'BANK_COMMON')) { foreach ($w in $both[$group]) { $cfg.Empty[$w.Replace(' ', '').ToLowerInvariant()] = $true } }
    foreach ($w in $both['TITLE']) { $cfg.Title[$w.ToLowerInvariant()] = $true }
    # A title with a particle, "deputy" in "Yun Bora the deputy has ...". Longer titles are put together from known
    # ones ("chief" + "researcher"); a grade is one too.
    $long = Join-PcgRedactWords (@($both['TITLE'] | Where-Object { $_.Length -gt 1 }))
    $cfg.TitleToken = New-PcgRedactRegex ('^(?:(?:' + $long + '){1,3}|' + (Join-PcgRedactWords (@($both['TITLE'] | Where-Object { $_.Length -eq 1 }))) + '|[0-9]{1,2}\uAE09)\.?(?:\uB2D8)?(?:\uC740|\uB294|\uC774|\uAC00|\uC744|\uB97C|\uC758|\uC640|\uACFC|\uB3C4|\uC5D0\uAC8C|\uAED8|\uD55C\uD14C)?$')
    # Behind a name a longer word with the ending of an occupation is one, listed or not.
    $cfg.Occupation = New-PcgRedactRegex '^[\uAC00-\uD7A3]{2,7}[\uC7A5\uC6D0\uC0AC\uAD00\uC5ED](?:\uB2D8)?$'
    # Behind a name written with a blank: a title, not one that is also an everyday syllable.
    $cfg.TitleNext = New-PcgRedactRegex ('\G ?(?:' + $long + '|[\uB2D8\uC528\uAD70\uC591])(?![\uAC00-\uD7A3])')

    # --- words that look like the name of a field without being listed (Test-PcgRedactHeading)
    $cfg.Heading = @{}
    $heads = @($lists['HEAD_WORD'].ko)
    foreach ($w in $heads) { $cfg.Heading[$w] = $true }
    $cfg.HeadEnd = New-PcgRedactRegex ('^[\uAC00-\uD7A3]{2,}(?:' + (Join-PcgRedactWords (@($heads) + @($lists['FIELD_LABEL'].ko | Where-Object { ($_.Length -gt 1) -and ($_ -cnotmatch ' ') }))) + ')$')
    # Korean, Chinese, English: which writing of the name follows
    $cfg.Script = New-PcgRedactRegex '^(?:\uD55C\uAE00|\uD55C\uC790|\uC601\uBB38|\uAD6D\uBB38|\uD55C\uBB38|\u6F22\u5B57)$'
    # a department: names ending like this are rare, names ending like "laboratory" (sil) are not
    $cfg.Department = New-PcgRedactRegex '(?:\uD300|\uBD80|\uACFC)$'
    # endings of spoken sentences (yo, jyo, kka; da behind three syllables)
    $cfg.Talk = New-PcgRedactRegex '[\uC694\uC8E0\uAE4C]$|^.{3}\uB2E4$|^.{2}(?:\uD574\uC11C|\uC544\uC11C|\uC5B4\uC11C|\uB77C\uC11C|\uC9C0\uB9CC|\uB294\uB370|\uC740\uB370|\uB2C8\uAE4C|\uAC70\uB4E0|\uCC98\uB7FC|\uAE4C\uC9C0|\uBD80\uD130|\uBA74\uC11C|\uC5D0\uC11C|\uC5D0\uAC8C|\uD558\uACE0|\uC73C\uB85C)$'
    # a particle that ends no name, or one behind a syllable that stands there in no given name
    $cfg.Topic = New-PcgRedactRegex '[\uB294\uB97C]$|[^\uC9C0\uD558\uC0C1\uBCF4\uC131\uC815\uC608\uB2E4\uC2DC\uC8FC\uCC44\uAC00\uC18C\uC720\uACE0\uC601\uD61C\uC138\uC7AC\uD0DC\uD6A8\uC2B9\uBBFC\uACBD\uB3C4\uC9C4\uAE30\uB77C\uD76C\uC218\uC11C\uC544\uC870\uB098\uBBF8\uC5F0\uC724\uC900\uD604\uC6D0\uC120\uC740][\uC740\uC774\uAC00\uC744]$'
    $cfg.Place = New-PcgRedactRegex ('(?:' + (Join-PcgRedactWords $both['AFFILIATION']) + ')[0-9]*$|^(?:' + (Join-PcgRedactWords $lists['AFFILIATION'].ko) + ')$|^[0-9]+(?:\uD559\uB144|\uBC18|\uC870|\uD300|\uCE35|\uAE30)$')
    # Particles and titles written onto a name, up to the end of the word: "eun" is one, "eunhaeng" (bank) is not.
    $cfg.Suffix = New-PcgRedactRegex ('\G(?:' + (Join-PcgRedactWords (@($lists['NAME_SUFFIX'].ko) + @($lists['TITLE'].ko | Where-Object { $_.Length -gt 1 }))) + '){1,4}(?![\uAC00-\uD7A3])')
    # "seller  Yun Bora (seal)" and "address  Seoul ... 12" without a colon, at the start of a line (PN-13)
    $cfg.RoleLine = New-PcgRedactRegex ('^((?:' + (Join-PcgRedactSpaced (@(@($lists['ROLE'].ko) + @($lists['NAME_STRONG'].ko) | Where-Object { $_.Length -gt 1 }))) + ')(?:\uB2D8)?|[\uAC11\uC744\uBCD1])[ \t\u00A0\u3000]+(?=[\p{L}])')
    # What stands right in front of a two-letter name of the user's list when both are written together (PN-22).
    $cfg.FrontWord = New-PcgRedactRegex ('(?:' + (Join-PcgRedactWords (@($lists['ROLE'].ko) + @($lists['TITLE'].ko) + @($lists['NAME_STRONG'].ko) + @($lists['PHONE'].ko) + @($lists['AFFILIATION'].ko))) + '|[\uC740\uB294\uC774\uAC00\uC744\uB97C\uC758\uC5D0\uACFC\uC640\uB3C4\uB85C])$')
    # Headings that contain a word for an account or a phone, and those that name another number (PN-24)
    $cfg.LooseAccount = New-PcgRedactRegex '\uACC4\uC88C|\uD1B5\uC7A5|(?<![a-z])(?:bank )?account' -IgnoreCase
    $cfg.LoosePhone = New-PcgRedactRegex '\uC804\uD654|\uC5F0\uB77D\uCC98|\uC5F0\uB77D\uB9DD|\uD734\uB300\uD3F0|\uD578\uB4DC\uD3F0|\uD734\uB300\uBC88\uD638|\uBAA8\uBC14\uC77C|\uC9C1\uD1B5|\uC5F0\uB77D ?(?:\uAC00\uB2A5|\uBC1B\uC73C\uC2E4|\uBC1B\uC744)|phone|mobile' -IgnoreCase
    $cfg.LooseOther = New-PcgRedactRegex ((Join-PcgRedactWords (@($both['NEGATIVE']) + @($both['VERSION']))) + '|\uD69F\uC218|\uAC74\uC218|\uAE08\uC561|\uC2DC\uAC04|\uC77C\uC2DC|\uB0A0\uC9DC|\uC77C\uC790') -IgnoreCase
    $cfg.LooseCode = New-PcgRedactRegex '\uBC14\uCF54\uB4DC|\uC0C1\uD488 ?\uCF54\uB4DC|bar ?code|^(?:ean|gtin)' -IgnoreCase
    $cfg.Loose = @{}
    # "account holder Yun Bora" somewhere in a line: reported, not masked (review.ps1)
    $cfg.StrongWord = New-PcgRedactRegex ('(?<![\uAC00-\uD7A3])(?:' + (Join-PcgRedactWords (@($lists['NAME_STRONG'].ko))) + ')[ \u00A0]{1,4}([\uAC00-\uD7A3]{3})(?![\uAC00-\uD7A3])|(?<![\uAC00-\uD7A3])(?:' + (Join-PcgRedactWords (@($lists['ROLE'].ko | Where-Object { $_.Length -gt 1 }))) + ')[ \u00A0]{1,4}([\uAC00-\uD7A3]{3})(?=[ \u00A0]?(?:[),/]|\r?\n|$))')
    $cfg.AddressLine = New-PcgRedactRegex ('^((?:' + (Join-PcgRedactSpaced (@($lists['ADDRESS_FIELD'].ko))) + '))[ \t\u00A0\u3000]+(?=[\p{L}(])')
    # Something that may be a place without a road or a number: "Hilton Hotel 1203", "headquarters, 3rd floor"
    $cfg.PlaceHint = New-PcgRedactRegex '[0-9][ ]?(?:\uCE35|\uD638|\uB3D9|\uBC88)|[\uAC00-\uD7A3](?:\uBE4C\uB529|\uD638\uD154|\uBAA8\uD154|\uC544\uD30C\uD2B8|\uBE4C\uB77C|\uD0C0\uC6CC|\uC13C\uD130|\uAE30\uC219\uC0AC|\uC624\uD53C\uC2A4\uD154|\uB9E8\uC158)|(?<![\uAC00-\uD7A3])[\uAC00-\uD7A3]{2,}[\uC2DC\uB3C4\uAD70\uAD6C\uC74D\uBA74\uB3D9](?=[ ,]|$)'
    $cfg.AddressText = New-PcgRedactRegex '[\uC2DC\uB3C4\uAD6C\uAD70\uC74D\uBA74\uB3D9\uB9AC\uB85C\uAE38](?=$|[ ,0-9(])|\uBC88\uC9C0'
    $cfg.WordStart = New-PcgRedactRegex '(?<![\uAC00-\uD7A3A-Za-z])[^\s,;:|]'
    # a cell that can only be a place: a digit, or the ending of a Korean district, road or village
    $cfg.PlaceText = New-PcgRedactRegex '[0-9]|[\uC2DC\uB3C4\uAD6C\uAD70\uC74D\uBA74\uB3D9\uB9AC\uB85C\uAE38](?:$|[ ,])'
    $script:PcgRedactFieldConfig = $cfg
    return $cfg
}

function Get-PcgRedactLabel {
    # Kinds of a label ('NAME', 'PHONE+OTHER', ...) or '' when Text is not a label as a whole. Results are cached; the
    # table model asks the cache itself and only calls for texts it has not seen. Blanks do not count, however many
    # stand between the letters (PN-15).
    param($Cfg, [string]$Text)
    # A marker in it: "name: [masked]" is a field with its value, not the label of the next cell.
    if (($Text.Length -gt 60) -or ($Text.IndexOf([char]0x25A1) -ge 0)) { return '' }
    $known = $Cfg.Cache[$Text]
    if ($null -ne $known) { return $known }
    $kinds = ''
    $whole = $Text.Trim($PcgRedactEdges)
    if ($whole.Length -ge 7) { $m = $Cfg.Ask.Match($whole); if (-not $m.Success) { $m = $Cfg.Ask.Match($Cfg.Paren.Replace($whole, '').Trim()) }; if ($m.Success) { $kinds = Get-PcgRedactLabel $Cfg $m.Groups[1].Value; $Cfg.Cache[$Text] = $kinds; return $kinds } }
    $tries = @($whole)
    if ($Text.IndexOfAny($Cfg.Special) -ge 0) {
        # As it is first ("H.P"), then without bullets, numbers and party marks in front.
        $tries = @($Cfg.Paren.Replace($whole, ''), $Cfg.Paren.Replace($Cfg.Lead.Replace($whole, ''), ''))
    } else { $lead = $Cfg.Lead.Replace($whole, ''); if ($lead.Length -lt $whole.Length) { $tries += $lead } }
    foreach ($bare in $tries) {
        # One label, also when it is broken into lines; then several, every part a label of its own.
        $one = $Cfg.NotWord.Replace($bare, '').ToLowerInvariant()
        if (($one.Length -eq 0) -or ($one.Length -gt 40)) { continue }
        if ($one.IndexOf([char]0x2F) -lt 0) { $kinds = Get-PcgRedactLabelWord $Cfg $one }
        if ($kinds.Length -gt 0) { break }
        if (-not $Cfg.And.IsMatch($bare)) { continue }
        foreach ($piece in $Cfg.And.Replace($bare, '/').Split([char]0x2F)) {
            $part = $Cfg.NotWord.Replace($piece, '').ToLowerInvariant()
            if ($part.Length -eq 0) { continue }
            $kind = Get-PcgRedactLabelWord $Cfg $part
            # "name/English": a word that only qualifies the other one
            if (($kind.Length -eq 0) -and ($Cfg.Qualifier.ContainsKey($part) -or $Cfg.Script.IsMatch($part))) { continue }
            if ($kind.Length -eq 0) { $kinds = ''; break }
            foreach ($k in $kind.Split([char]0x2B)) { if (('+' + $kinds + '+').IndexOf('+' + $k + '+') -lt 0) { if ($kinds.Length -gt 0) { $kinds += '+' }; $kinds += $k } }
        }
        if ($kinds.Length -gt 0) { break }
    }
    if ($Cfg.Cache.Count -gt 50000) { $Cfg.Cache.Clear() }
    $Cfg.Cache[$Text] = $kinds
    return $kinds
}

function Get-PcgRedactLabelWord {
    param($Cfg, [string]$Word)
    $kind = $Cfg.Exact[$Word]
    if ($null -ne $kind) { return $kind }
    # "name2": the second one of its kind
    $bare = $Word.TrimEnd([char[]]'0123456789')
    if (($bare.Length -gt 1) -and ($bare.Length -ge ($Word.Length - 2)) -and ($bare.Length -lt $Word.Length) -and $Cfg.Exact.ContainsKey($bare)) { return $Cfg.Exact[$bare] }
    if (-not $Cfg.Hint.IsMatch($Word)) { return '' }
    foreach ($f in $Cfg.Forms) { if ($f[1].IsMatch($Word)) { return $f[0] } }
    return ''
}

function Test-PcgRedactDayWord {
    # Three syllables like "day of payment": a known word and one more. As a heading more likely than as a name.
    param($Cfg, [string]$Text)
    $t = $Text.Trim($PcgRedactEdges)
    if (($t.Length -ne 3) -or ("$([char]0xC77C)$([char]0xB960)$([char]0xB7C9)$([char]0xB780)$([char]0xBA85)$([char]0xBE44)$([char]0xCC98)$([char]0xC561)$([char]0xBCC4)$([char]0xC99D)".IndexOf($t[2]) -lt 0)) { return $false }
    $two = $t.Substring(0, 2)
    return ($Cfg.Heading.ContainsKey($two) -or $Cfg.Stop.ContainsKey($two) -or $Cfg.Exact.ContainsKey($two))
}

function Test-PcgRedactHeading {
    # PN-16: a word that names a field although no list has it. Such a cell never is a name, however it begins. Used
    # for cells in the places of labels and for words of four syllables, where hardly any name is that long. Three
    # syllables count only when they are listed: "yongil" ends a name as well as "day of use".
    param($Cfg, [string]$Text)
    $t = $Text.Trim($PcgRedactEdges).Replace(' ', '')
    if (($t.Length -lt 2) -or ($t.Length -gt 20)) { return $false }
    if ($Cfg.Heading.ContainsKey($t) -or $Cfg.Exact.ContainsKey($t.ToLowerInvariant()) -or $Cfg.Script.IsMatch($t)) { return $true }
    return (($t.Length -ge 4) -and $Cfg.HeadEnd.IsMatch($t) -and (-not $Cfg.Compound.IsMatch($t)))
}

# ---------------------------------------------------------------- names

function Test-PcgRedactPerson {
    # Shape of a name: a Korean surname and one to three syllables, or two or more capitalised English words; not one
    # of the everyday words, titles and departments that look the same.
    param($Cfg, [string]$Text)
    $rare = $Cfg.Rare.IsMatch($Text)
    if ($rare -and ($Cfg.RareEnd.IsMatch($Text) -or (Test-PcgRedactDayWord $Cfg $Text))) { return $false }
    if ($rare -or $Cfg.Person.IsMatch($Text)) {
        $t = $Text.Replace(' ', '')
        if (($t.Length -ge 3) -and $Cfg.Talk.IsMatch($t)) { return $false }
        if (($t.Length -ge 4) -and $Cfg.HeadEnd.IsMatch($t) -and (-not $Cfg.Compound.IsMatch($t))) { return $false }
        # "called", "applied": an everyday word with the ending of a note
        if (($t.Length -eq 3) -and (($t[2] -eq [char]0xD568) -or ($t[2] -eq [char]0xB428)) -and ($Cfg.Stop.ContainsKey($t.Substring(0, 2)) -or $Cfg.Exact.ContainsKey($t.Substring(0, 2)))) { return $false }
        return ((-not $Cfg.Stop.ContainsKey($t)) -and (-not $Cfg.Title.ContainsKey($t)) -and (-not $Cfg.Exact.ContainsKey($t)) -and (-not (($t.Length -eq 3) -and $Cfg.Department.IsMatch($t))) -and (-not (($t.Length -gt 3) -and $Cfg.Place.IsMatch($t))))
    }
    return ($Cfg.Latin.IsMatch($Text) -and (-not $Cfg.Stop.ContainsKey($Text.Replace(' ', '').ToLowerInvariant())))
}

function Test-PcgRedactUnknownWord {
    # PN-21: one word of two to four syllables that is no surname, title, department or everyday word known here.
    param($Cfg, [string]$Text)
    $t = $Text.Trim($PcgRedactEdges)
    if (($t.Length -lt 2) -or ($t.Length -gt 4) -or ($t -cnotmatch '^[\uAC00-\uD7A3]+\z')) { return $false }
    if ($Cfg.Stop.ContainsKey($t) -or $Cfg.Title.ContainsKey($t) -or $Cfg.Exact.ContainsKey($t) -or $Cfg.Qualifier.ContainsKey($t) -or $Cfg.TitleToken.IsMatch($t)) { return $false }
    return (-not ($Cfg.Place.IsMatch($t) -or $Cfg.Talk.IsMatch($t) -or $Cfg.Department.IsMatch($t) -or (Test-PcgRedactHeading $Cfg $t) -or (Test-PcgRedactDayWord $Cfg $t) -or ((Get-PcgRedactLabel $Cfg $t).Length -gt 0)))
}

function Get-PcgRedactNameLength {
    # "Hong Gildong-manager" written as one word: how much of it is the name (0 = no title at the end). The longest
    # title that fits is cut off. One-syllable titles are also ordinary last syllables of names, so they need a full
    # three-syllable name in front.
    param($Cfg, [string]$Text)
    $end = $Text.Length
    if (($end -ge 4) -and ($Text[$end - 1] -eq [char]0xB2D8)) { $end-- }
    for ($n = [Math]::Min(5, $end - 1); $n -ge 1; $n--) {
        $title = $Text.Substring($end - $n, $n)
        if (-not $Cfg.Title.ContainsKey($title)) { continue }
        $name = $end - $n
        if (($n -eq 1) -and ("$([char]0xB2D8)$([char]0xC528)$([char]0xC324)$([char]0xC0D8)".IndexOf($title) -lt 0)) { if (($name -lt 3) -or $Cfg.Compound.IsMatch($Text)) { continue } }
        if (($name -ge 1) -and ($name -le 4)) { return $name }
    }
    if (($end -lt $Text.Length) -and ($end -le 4)) { return $end }
    return 0
}

function Test-PcgRedactTopic {
    # WL-03: "the budget is 3,000", "the phone is 010-...": a word with a particle and a text that goes on, no name.
    # Three syllables; "eun" and "i" also end many given names ("Jeong Jieun"), so in front of these a syllable that
    # given names have there keeps the word a name. Next = the token behind it, $null when nothing follows.
    param($Cfg, [string]$Text, $Next)
    if (($null -eq $Next) -or ($Text.Length -ne 3)) { return $false }
    $rare = $Cfg.Rare.IsMatch($Text)
    # "Bin and ...": a two-letter name with "irang", unless a title or a number follows ("Jeong Irang")
    if ($Text.EndsWith("$([char]0xC774)$([char]0xB791)", [StringComparison]::Ordinal)) { return ($rare -or (([int]$Next[1][0] -ge 0xAC00) -and (($Next[1].Length -eq 1) -or (-not $Cfg.TitleToken.IsMatch($Next[1]))))) }
    if (-not $Cfg.Topic.IsMatch($Text)) { return $false }
    $two = $Text.Substring(0, 2)
    if ($Cfg.Stop.ContainsKey($two) -or $Cfg.Exact.ContainsKey($two) -or $Cfg.Heading.ContainsKey($two)) { return $true }
    return ($rare -and (-not $Cfg.TitleToken.IsMatch($Next[1])))
}

function Get-PcgRedactNameParts {
    # PN-07: the names in a value: start, length, start, length, ... (offsets in Value). A part of the value - between
    # commas, dots, slashes - counts when a name stands there alone or between titles, departments, brackets and
    # numbers. When a sentence goes on around it (a speaker label in a conversation), nothing is returned for it.
    param($Cfg, [string]$Value)
    $out = New-Object 'System.Collections.Generic.List[int]'
    # Somebody who asks or shouts is talking.
    if ($Value.IndexOfAny([char[]]@(0x3F, 0x21, 0xFF1F, 0xFF01)) -ge 0) { return , $out }
    $at = 0
    foreach ($part in $Value.Split($PcgRedactNameBreaks)) {
        # tokens with their places; brackets and markdown signs separate like blanks
        $tokens = New-Object 'System.Collections.Generic.List[object]'
        $p = 0
        $depth = 0
        while ($p -lt $part.Length) {
            while (($p -lt $part.Length) -and ((-not [char]::IsLetterOrDigit($part[$p])) -and ($part[$p] -ne [char]0x25A1))) {
                if ('([<'.IndexOf($part[$p]) -ge 0) { $depth++ } elseif ((')]>'.IndexOf($part[$p]) -ge 0) -and ($depth -gt 0)) { $depth-- }
                $p++
            }
            $s = $p
            while (($p -lt $part.Length) -and ([char]::IsLetterOrDigit($part[$p]) -or ($part[$p] -eq [char]0x25A1) -or ("'-.".IndexOf($part[$p]) -ge 0))) { $p++ }
            $t = $part.Substring($s, $p - $s).TrimEnd([char[]]"'-.")
            if ($t.Length -gt 0) { $tokens.Add(@(($at + $s), $t, $depth)) }
            if ($tokens.Count -gt 12) { break }
        }
        $at += $part.Length + 1
        if (($tokens.Count -eq 0) -or ($tokens.Count -gt 12)) { continue }

        # 'n' name (with start and length), 't' title / department / number, 'x' anything else
        $kinds = New-Object 'System.Collections.Generic.List[object]'
        $deep = New-Object 'System.Collections.Generic.List[int]'       # brackets around each kind
        $i = 0
        while ($i -lt $tokens.Count) {
            $deep.Add($tokens[$i][2])
            $t = $tokens[$i][1]
            $s = $tokens[$i][0]
            # Only what stands side by side belongs together, not a letter in brackets behind the name (PN-18).
            $next = $null
            if ((($i + 1) -lt $tokens.Count) -and ($tokens[$i + 1][2] -eq $tokens[$i][2])) { $next = $tokens[$i + 1] }
            # surname and given name apart, or every syllable apart
            if (($null -ne $next) -and ($t.Length -le 2) -and [string]::Equals($Value.Substring($s + $t.Length, $next[0] - $s - $t.Length), ' ')) {
                $long = $t
                $e = $s + $t.Length
                $k = $i + 1
                if (($t.Length -eq 1) -and ($next[1].Length -eq 1)) { while (($k -lt $tokens.Count) -and ($k -le ($i + 3)) -and ($tokens[$k][1].Length -eq 1) -and ($tokens[$k][0] -eq ($e + 1)) -and ($tokens[$k][2] -eq $tokens[$i][2])) { $long += ' ' + $tokens[$k][1]; $e = $tokens[$k][0] + 1; $k++ } }
                elseif (($next[1].Length -le 2) -and (-not $Cfg.TitleToken.IsMatch($next[1]))) { $long += ' ' + $next[1]; $e = $next[0] + $next[1].Length; $k++ }
                if (($k -gt ($i + 1)) -and ($long.Replace(' ', '').Length -ge 3) -and (Test-PcgRedactPerson $Cfg $long)) { $kinds.Add(@('n', $s, ($e - $s))); $i = $k; continue }
            }
            if ($Cfg.HasLatin.IsMatch($t)) {
                # two or more English words with capitals
                $k = $i
                $e = $s
                while (($k -lt $tokens.Count) -and ($tokens[$k][1] -cmatch "^[A-Z][A-Za-z.'-]*\z") -and (-not $Cfg.TitleToken.IsMatch($tokens[$k][1].ToLowerInvariant())) -and (($k -eq $i) -or (($tokens[$k][0] - $e) -eq 1))) { $e = $tokens[$k][0] + $tokens[$k][1].Length; $k++ }
                if ((($k - $i) -ge 2) -and (($k - $i) -le 5) -and (Test-PcgRedactPerson $Cfg $Value.Substring($s, $e - $s))) { $kinds.Add(@('n', $s, ($e - $s))); $i = $k; continue }
            }
            if ($Cfg.TitleToken.IsMatch($t.ToLowerInvariant())) { $kinds.Add(@('t')) }
            else {
                $n = $t.Length
                if ([int]$t[0] -ge 0xAC00) { $n = Get-PcgRedactNameLength $Cfg $t; if ($n -eq 0) { $n = $t.Length } }
                # "Kim-manager" stands for one person: taken as a whole.
                if (($n -eq 1) -and $Cfg.Person.IsMatch($t)) { $kinds.Add(@('n', $s, $t.Length)) }
                elseif (($n -eq 3) -and ($t.Length -eq 3) -and (Test-PcgRedactTopic $Cfg $t $(if (($i + 1) -lt $tokens.Count) { $tokens[$i + 1] } elseif ($Value.Length -gt ($s + 6)) { @(0, '~', 0) }))) { $kinds.Add(@('x')) }
                elseif (($n -ge 2) -and (Test-PcgRedactPerson $Cfg $t.Substring(0, $n))) { $kinds.Add(@('n', $s, $n)) }
                elseif ($Cfg.Place.IsMatch($t.ToLowerInvariant()) -or ($t.IndexOf([char]0x25A1) -ge 0) -or ($t -cmatch '^[0-9.-]+\z')) { $kinds.Add(@('t')) }
                elseif (($kinds.Count -gt 0) -and ($kinds[$kinds.Count - 1][0] -ceq 'n') -and ($deep[$deep.Count - 2] -eq $tokens[$i][2]) -and $Cfg.Occupation.IsMatch($t)) { $kinds.Add(@('t')) }
                else { $kinds.Add(@('x')) }
            }
            $i++
        }
        # "Nuri Tech, Byeon Sanguk (manager)": nothing but titles behind the name, so it is no sentence.
        $sure = -1
        for ($i = $kinds.Count - 1; ($i -gt 0) -and ($kinds[$i][0] -ceq 't'); $i--) { if (($kinds[$i - 1][0] -ceq 'n') -and ($kinds[$i - 1][2] -ge 3) -and ($i -le 3)) { $sure = $i - 1 } }
        # A word of a sentence next to it makes it a word of the sentence too, and so on along the row. A remark in
        # brackets is no neighbour: "Yun Bora (signature)".
        for ($i = 1; $i -lt $kinds.Count; $i++) { if (($i -ne $sure) -and ($kinds[$i][0] -ceq 'n') -and ($kinds[$i - 1][0] -ceq 'x') -and ($deep[$i] -eq $deep[$i - 1])) { $kinds[$i] = @('x') } }
        for ($i = $kinds.Count - 2; $i -ge 0; $i--) { if (($kinds[$i][0] -ceq 'n') -and ($kinds[$i + 1][0] -ceq 'x') -and ($deep[$i] -eq $deep[$i + 1])) { $kinds[$i] = @('x') } }
        for ($i = 0; $i -lt $kinds.Count; $i++) {
            if ($kinds[$i][0] -cne 'n') { continue }
            $out.Add($kinds[$i][1])
            $out.Add($kinds[$i][2])
        }
    }
    return , $out
}

function Add-PcgRedactName {
    # Remembers a name for the search in the whole document (PN-02, PN-09, PN-11, PN-12). "Kim Yeonghui", written apart
    # or together, is one name; a longer one keeps its words, and every way to write the blanks is searched
    # (Get-PcgRedactNameForms). Guard: the word may be an everyday one, so it counts only with a particle, a title or a
    # sign behind it.
    param($State, [string]$Name, [string]$RuleId, [bool]$Guard = $false)
    $n = ((ConvertTo-PcgRedactFolded $Name).Trim($PcgRedactEdges).Split([char[]]@(32, 9), [StringSplitOptions]::RemoveEmptyEntries) -join ' ')
    if ($n.Length -lt 2) { return }
    if (([int]$n[0] -ge 0xAC00) -and ($n.IndexOf([char]32) -gt 0)) {
        $flat = $n.Replace(' ', '')
        if ((Get-PcgRedactFieldConfig).Person.IsMatch($n) -or ($flat.Length -eq 2)) { $n = $flat }
    }
    if (-not $State.Names.ContainsKey($n)) { $State.Names[$n] = $RuleId; if ($Guard) { $State.Guard[$n] = $true } }
    elseif (-not $Guard) { if ($State.Guard.ContainsKey($n)) { $State.Guard.Remove($n); $State.NameIndex = $null } }
    # The user's own list comes before what the document says.
    if (($RuleId -ceq 'P-NAME-03') -and ($State.Names[$n] -cne $RuleId)) { $State.Names[$n] = $RuleId; $State.NameIndex = $null }
}

function Get-PcgRedactOtherName {
    # PN-12: the name in the value of a strong field that has no Korean shape: two to five words ("Maria Garcia" in any
    # writing), or one short word. Returns @(name, guard) or $null when the value is a title, a department, a time, a
    # bank, a sentence or anything with numbers.
    param($Cfg, [string]$Value)
    if (($Value.Length -gt 60) -or ($Value.IndexOf([char]0x25A1) -ge 0) -or ($Value.IndexOf([char]64) -ge 0)) { return $null }
    $words = New-Object 'System.Collections.Generic.List[string]'
    foreach ($w in $Cfg.Paren.Replace($Value.Replace([char]0xA0, ' '), ' ').Split([char[]]@(32, 9), [StringSplitOptions]::RemoveEmptyEntries)) {
        $t = $w.Trim($PcgRedactEdges)
        if ($t.Length -gt 0) { $words.Add($t) }
    }
    while (($words.Count -gt 1) -and (($words[$words.Count - 1].Length -gt 1) -or ("$([char]0xB2D8)$([char]0xC528)$([char]0xAD70)$([char]0xC591)".IndexOf($words[$words.Count - 1]) -ge 0)) -and $Cfg.TitleToken.IsMatch($words[$words.Count - 1].ToLowerInvariant())) { $words.RemoveAt($words.Count - 1) }
    if (($words.Count -eq 0) -or ($words.Count -gt 5)) { return $null }
    if ($null -eq $Cfg.Word) { $Cfg.Word = New-PcgRedactRegex "^(?:[\uAC00-\uD7A3]{1,10}|[\u4E00-\u9FFF]{1,6}|[A-Z][A-Za-z'.-]{0,29})$" }
    for ($i = 0; $i -lt $words.Count; $i++) {
        $t = $words[$i]
        if (-not $Cfg.Word.IsMatch($t)) { return $null }
        $l = $t.ToLowerInvariant()
        if ($t.Length -eq 1) { continue }
        if ($Cfg.Stop.ContainsKey($l) -or $Cfg.Exact.ContainsKey($l) -or $Cfg.Title.ContainsKey($l) -or $Cfg.TitleToken.IsMatch($l) -or (Test-PcgRedactHeading $Cfg $t) -or (($t.Length -gt 2) -and ($Cfg.Place.IsMatch($l) -or $Cfg.Talk.IsMatch($t)))) { return $null }
    }
    if ($words.Count -gt 1) {
        $all = $words -join ' '
        if ($all.Length -lt 4) { return $null }
        return , @($all, $false)
    }
    $t = $words[0]
    if (($t.Length -lt 2) -or ([int]$t[0] -lt 0x4E00)) { return $null }
    if ([int]$t[0] -lt 0xAC00) { return , @($t, $false) }
    $n = $t.Length
    if ($t[$n - 1] -eq [char]0xB2D8) { $n-- }
    if ($n -lt 2) { return $null }
    return , @($t.Substring(0, $n), $true)
}

function Add-PcgRedactNamesFrom {
    # Registers the names inside a value of a name field. Everyday words are not remembered: the whole document would
    # lose them ("tomorrow", "sales team"). Strong: the field holds nothing but names, whatever they look like.
    param($State, $Cfg, [string]$Value, [bool]$Strong = $false)
    if (($Value.Length -le 3) -and $Cfg.Person.IsMatch($Value) -and ((Get-PcgRedactNameLength $Cfg $Value) -le 1)) {
        if (Test-PcgRedactPerson $Cfg $Value) { Add-PcgRedactName $State $Value 'P-NAME-01' }
        return
    }
    $parts = Get-PcgRedactNameParts $Cfg $Value
    for ($i = 0; $i -lt $parts.Count; $i += 2) {
        $name = $Value.Substring($parts[$i], $parts[$i + 1])
        Add-PcgRedactName $State $name 'P-NAME-01' $Cfg.Rare.IsMatch($name)
    }
    if ($Strong -and ($parts.Count -eq 0)) {
        $other = Get-PcgRedactOtherName $Cfg $Value
        if ($null -ne $other) { Add-PcgRedactName $State $other[0] 'P-NAME-01' $other[1] }
    }
}

function Get-PcgRedactNameForms {
    # The ways one name is written: with and without each of its blanks. A Korean name of three to five syllables also
    # with the surname or every syllable apart; not one of two syllables, whose parts are ordinary words - unless the
    # user has listed it (Listed). Then every division counts (PN-11).
    param($Cfg, [string]$Name, [bool]$Listed = $false, [bool]$Guard = $false)
    $out = New-Object 'System.Collections.Generic.List[string]'
    $out.Add($Name)
    if ($Name.IndexOf([char]32) -ge 0) {
        $words = $Name.Split([char]32)
        $gaps = $words.Length - 1
        # A listed name: every letter apart as well, when there are few of them.
        $flat = $Name.Replace(' ', '')
        if ($Listed -and ($flat.Length -le 4) -and ([int]$Name[0] -ge 0x4E00)) { return , (Get-PcgRedactNameForms $Cfg $flat $true $Guard) }
        if ($gaps -le 4) {
            for ($mask = 0; $mask -lt ([int][Math]::Pow(2, $gaps) - 1); $mask++) {
                $t = $words[0]
                for ($g = 0; $g -lt $gaps; $g++) { if (($mask -shr $g) -band 1) { $t += ' ' }; $t += $words[$g + 1] }
                $out.Add($t)
            }
        } else { $out.Add($Name.Replace(' ', '')) }
        return , $out.ToArray()
    }
    if (([int]$Name[0] -lt 0x4E00) -or (([int]$Name[0] -lt 0xAC00) -and (-not $Listed))) { return , $out.ToArray() }
    if ($Listed -and ($Name.Length -le 4)) {
        $gaps = $Name.Length - 1
        for ($mask = 1; $mask -lt [int][Math]::Pow(2, $gaps); $mask++) {
            $t = [string]$Name[0]
            for ($g = 0; $g -lt $gaps; $g++) { if (($mask -shr $g) -band 1) { $t += ' ' }; $t += $Name[$g + 1] }
            $out.Add($t)
        }
        return , $out.ToArray()
    }
    if (($Name.Length -lt 3) -or ($Name.Length -gt 5) -or $Guard) { return , $out.ToArray() }
    $cut = 1
    if ($Cfg.Compound.IsMatch($Name)) { $cut = 2 }
    $out.Add($Name.Substring(0, $cut) + ' ' + $Name.Substring($cut))
    $out.Add(($Name.ToCharArray() -join ' '))
    return , $out.ToArray()
}

function Get-PcgRedactLooseFlags {
    # PN-24: what a heading nobody listed says about the numbers below it: 8 phone, 16 account, 4096 a product code. A
    # number must still have the right shape, so a word inside the heading is enough.
    param($Cfg, [string]$Text)
    if (($Text.Length -lt 2) -or ($Text.Length -gt 40)) { return 0 }
    $f = $Cfg.Loose[$Text]
    if ($null -ne $f) { return $f }
    $f = 0
    if ($Cfg.LooseCode.IsMatch($Text)) { $f = 4096 }
    elseif (-not $Cfg.LooseOther.IsMatch($Text.Replace(' ', ''))) {
        if ($Cfg.LooseAccount.IsMatch($Text)) { $f = 16 } elseif ($Cfg.LoosePhone.IsMatch($Text)) { $f = 8 }
    }
    if ($Cfg.Loose.Count -gt 20000) { $Cfg.Loose.Clear() }
    $Cfg.Loose[$Text] = $f
    return $f
}
