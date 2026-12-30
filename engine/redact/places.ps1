# places.ps1 - complete Korean addresses without a field name (PN-20, Windows PowerShell 5.1).
#
# A region (province, city, county or district) with a road and building number, or with a neighbourhood and lot number,
# is an address wherever it stands; the details behind it - building, floor, room, brackets - belong to it. The name of a
# region or a road alone is none. A road with a number and a flat but without a region is reported (review.ps1).
# Many Korean words end like regions ("again") and roads ("newly"), and many numbers count something ("3 days"): the
# lists below leave these out. This file must stay pure ASCII. Dot-source detect.ps1 and mask.ps1 first.

function Get-PcgRedactPlaceRules {
    if ($null -ne $script:PcgRedactPlaceRx) { return $script:PcgRedactPlaceRx }
    $b = '[ \u00A0]'
    $ko = '[\uAC00-\uD7A3]'
    $any = '[\uAC00-\uD7A3A-Za-z0-9]'
    # everyday words with the ending of a city, county or district; of a road; of a neighbourhood
    $notRegion = '\uBC18\uB4DC\uC2DC|\uC77C\uC2DC|\uB2F9\uC2DC|\uB3D9\uC2DC|\uC989\uC2DC|\uB2E4\uC2DC|\uC7A0\uC2DC|\uD639\uC2DC|\uC5ED\uC2DC|\uC784\uC2DC|\uC218\uC2DC|\uC0C1\uC2DC|\uB9E4\uC2DC|\uD544\uC694\uC2DC|\uC2E0\uCCAD\uC2DC|\uBC29\uBB38\uC2DC|\uC774\uC6A9\uC2DC|\uC811\uC218\uC2DC|\uB3C4\uCC29\uC2DC|\uD1F4\uADFC\uC2DC|\uCD9C\uADFC\uC2DC|\uBC1C\uC0DD\uC2DC|\uBCC0\uACBD\uC2DC|\uC791\uC5C5\uC2DC|\uB3C4\uAD6C|\uC694\uAD6C|\uC5F0\uAD6C|\uCE5C\uAD6C|\uC785\uAD6C|\uCD9C\uAD6C|\uCD9C\uC785\uAD6C|\uC57C\uAD6C|\uCD95\uAD6C|\uB18D\uAD6C|\uBC30\uAD6C|\uD0C1\uAD6C|\uAE30\uAD6C|\uAC00\uAD6C|\uC601\uAD6C|\uC778\uAD6C|\uC9C0\uAD6C|\uBCF5\uAD6C|\uCCAD\uAD6C|\uD56D\uAD6C|\uCC3D\uAD6C|\uC804\uC2DC|\uD45C\uC2DC|\uC9C0\uC2DC|\uAC8C\uC2DC|\uAC1C\uC2DC|\uC81C\uC2DC|\uBA85\uC2DC|\uAC10\uC2DC|\uBB34\uC2DC|\uC751\uC2DC|\uC2E4\uC2DC|\uC608\uC2DC'
    $notRoad = '\uBCC4\uB3C4\uB85C|\uC0C8\uB85C|\uC11C\uB85C|\uBC14\uB85C|\uB530\uB85C|\uBCC4\uB85C|[\uAC00-\uD7A3]{0,8}\uBCC4\uB85C|[\uAC00-\uD7A3]{0,10}\uC73C\uB85C|\uCD94\uAC00\uB85C|\uC2E4\uC81C\uB85C|\uADF8\uB300\uB85C|\uC774\uB300\uB85C|\uB73B\uB300\uB85C|\uB9C8\uC74C\uB300\uB85C|\uC81C\uB300\uB85C|[\uAC00-\uD7A3]{2,4}(?:\uD68D|\uC815|\uC11C|\uC900|\uB840|\uCE68|\uCE59)\uB300\uB85C|\uCC28\uB840\uB85C|\uC784\uC758\uB85C|\uB2E8\uC704\uB85C|\uC790\uCCB4\uB85C|\uC758\uC678\uB85C|\uC218\uC2DC\uB85C|\uB300\uCCB4\uB85C|\uC9C4\uC9DC\uB85C|\uC815\uB9D0\uB85C|\uC5B5\uC9C0\uB85C|\uCD5C\uB300\uB85C|\uCD5C\uC18C\uB85C|\uD68C\uC758\uB85C|\uACBD\uAE30\uB85C|\uACE0\uC18D\uB3C4\uB85C|\uCCA0\uB85C|\uD1B5\uB85C|\uACBD\uB85C|\uC9C4\uB85C|\uB3C4\uB85C|\uCC28\uB85C|\uC120\uB85C|\uD65C\uB85C|\uAE30\uB85C|\uD589\uB85C|\uD56D\uB85C|\uC218\uB85C|\uBBF8\uB85C'
    $notLot = '\uD65C\uB3D9|\uC774\uB3D9|\uC6B4\uB3D9|\uD589\uB3D9|\uC790\uB3D9|\uACF5\uB3D9|\uC544\uB3D9|\uB178\uB3D9|\uBCC0\uB3D9|\uC791\uB3D9|\uC5F0\uB3D9|\uD569\uB3D9|\uCD9C\uB3D9|\uAC00\uB3D9|\uAC10\uB3D9|\uCDA9\uB3D9|\uC218\uB3D9|\uC6B0\uB9AC|\uC790\uB9AC|\uAD00\uB9AC|\uCC98\uB9AC|\uC815\uB9AC|\uAC70\uB9AC|\uB9C8\uBB34\uB9AC|\uBD84\uB9AC|\uC218\uB9AC|\uC694\uB9AC|\uB17C\uB9AC|\uC2EC\uB9AC|\uB300\uB9AC|\uC2B9\uB9AC|\uC720\uB9AC|\uAD8C\uB9AC|\uC18C\uB9AC|\uBA38\uB9AC|\uBE68\uB9AC|\uBBF8\uB9AC|\uD3C9\uAC00|\uCC38\uAC00|\uCD94\uAC00|\uD734\uAC00|\uC99D\uAC00|\uD5C8\uAC00|\uAD6D\uAC00|\uC778\uAC00|\uBB3C\uAC00|\uB2E8\uAC00|\uC6D0\uAC00|\uC815\uAC00|\uC2DC\uAC00|\uC804\uBB38\uAC00|\uC791\uAC00|\uD654\uAC00|\uB204\uAC00|\uB300\uAC00|\uD6A8\uACFC\uAC00'
    $province = '(?:\uC11C\uC6B8|\uBD80\uC0B0|\uB300\uAD6C|\uC778\uCC9C|\uAD11\uC8FC|\uB300\uC804|\uC6B8\uC0B0|\uC138\uC885)(?:\uD2B9\uBCC4\uC790\uCE58\uC2DC|\uD2B9\uBCC4\uC2DC|\uAD11\uC5ED\uC2DC|\uC2DC)?|\uACBD\uAE30\uB3C4?|\uAC15\uC6D0(?:\uD2B9\uBCC4\uC790\uCE58\uB3C4|\uB3C4)?|\uCDA9\uCCAD[\uB0A8\uBD81]\uB3C4|\uCDA9[\uB0A8\uBD81]|\uC804\uB77C[\uB0A8\uBD81]\uB3C4|\uC804\uBD81\uD2B9\uBCC4\uC790\uCE58\uB3C4|\uC804[\uB0A8\uBD81]|\uACBD\uC0C1[\uB0A8\uBD81]\uB3C4|\uACBD[\uB0A8\uBD81]|\uC81C\uC8FC(?:\uD2B9\uBCC4\uC790\uCE58\uB3C4|\uB3C4)?'
    $city = '(?!(?:' + $notRegion + ')' + $b + ')(?:[\uAC00-\uD7A3]{2,7}[\uC2DC\uAD70\uAD6C]|[\uC911\uB3D9\uC11C\uB0A8\uBD81]\uAD6C)'
    # province, perhaps a city without its ending ("Gyeonggi Seongnam Bundang-gu"), cities and districts, township
    $region = '(?:(?:' + $province + ')' + $b + '{1,3}(?:' + $ko + '{2,4}' + $b + '{1,2}(?=' + $ko + '{1,4}\uAD6C' + $b + '))?(?:' + $city + $b + '{1,3}){0,2}|(?:' + $city + $b + '{1,3}){1,3})' +
        '(?:' + $ko + '{1,5}[\uC74D\uBA74]' + $b + '{1,3}(?:' + $ko + '{1,5}[0-9]{0,2}\uB9AC' + $b + '{1,3}(?=' + $ko + '))?)?'
    # not a date, an amount, a count, an article of a law, a line of the underground
    $counted = '(?![0-9]|[-.:/][0-9]|,[0-9]{3}(?![0-9])|' + $b + '?(?:\uC77C|\uC6D4|\uB144|\uC2DC|\uBD84|\uCD08|\uC6D0|\uBA85|\uAC1C|\uAC74|\uD68C|\uCC28|\uBC88|%|\uB9CC|\uCC9C|\uC5B5|kg|km|cm|m|\u33A1|\uC8FC|\uBC30|\uC810|\uC7A5|\uCABD|\uC704|\uC870|\uD56D|\uC138|\uC0B4|\uC778|\uAD8C|\uB300|\uB3D9|\uCE35|\uD638)(?!' + $ko + ')|(?:\uC77C|\uC6D4|\uB144|\uC2DC\uAC04|\uC2DC|\uBD84|\uC6D0|\uBA85|\uAC1C|\uAC74|\uD68C|\uCC28|\uBC88(?!\uC9C0)|%|\uB9CC|\uCC9C|\uC5B5|km|kg|\uC810|\uC7A5|\uCABD|\uC704|\uC870|\uD56D|\uC138|\uC0B4|\uC778(?!\uADFC)|\uAD8C|\uB300|\uB3D9|\uCE35|\uD638))'
    $number = '(?:\uC9C0\uD558' + $b + '?|\uC0B0' + $b + '?)?[0-9]{1,4}(?:-[0-9]{1,4})?(?:\uBC88\uC9C0)?' + $counted
    $road = '(?!(?:' + $notRoad + ')' + $b + '{0,2}[0-9])[\uAC00-\uD7A3A-Za-z][\uAC00-\uD7A3A-Za-z0-9.\u00B7]{0,14}(?:\uB85C|\uAE38)(?:' + $b + '?[0-9]{1,4}(?:\uBC88?' + $ko + '?\uAE38))?'
    $lot = '(?!(?:' + $notLot + ')' + $b + ')' + $ko + '{1,6}[0-9]{0,2}(?:\uB3D9|\uB9AC|\uAC00)'
    # the end of a word, or a particle behind it
    $end = '(?![\uAC00-\uD7A3])|(?=(?:\uC73C\uB85C|\uB85C|\uC5D0\uC11C|\uC5D0|\uC758|\uC744|\uB97C|\uC740|\uB294|\uC774\uBA70|\uC774\uACE0|\uC774|\uAC00|\uC640|\uACFC|\uC785\uB2C8\uB2E4|\uC778|\uAE4C\uC9C0|\uBD80\uD130|\uC55E)(?![\uAC00-\uD7A3]))'
    # the end of something said: "it is room 302", "room 302, right?" (WL-01)
    $said = '(?:\uC774?\uC694|\uC774?\uC608\uC694|\uC774?\uC5D0\uC694|\uC774?[\uACE0\uAD6C]\uC694|\uC774?\uACE0|\uC774?\uC778\uB370\uC694?|\uC774?\uC8E0|\uC774?\uC9C0\uC694|\uC774?\uB124\uC694|\uC774?\uAC70\uB4E0\uC694|\uC774?\uB798\uC694|\uC774?\uB77C\uACE0\uC694?|\uC774?\uB77C\uC11C|\uC774?\uB791|\uC774\uC5C8\uC5B4\uC694|\uC774?\uC600\uC5B4\uC694|\uD558\uACE0|\uB3C4|\uB9CC|\uCBE4)(?![\uAC00-\uD7A3])'
    $end = $end + '|(?=' + $said + ')'
    $building = '\uC544\uD30C\uD2B8|\uBE4C\uB529|\uBE4C\uB77C|\uC624\uD53C\uC2A4\uD154|\uD0C0\uC6CC|\uB9E8\uC158|\uC8FC\uD0DD|\uC6D0\uB8F8|\uAE30\uC219\uC0AC|\uC0DD\uD65C\uAD00|\uC13C\uD130|\uC0C1\uAC00|\uAC74\uBB3C|\uD558\uC6B0\uC2A4|\uD330\uB9AC\uC2A4|\uCE90\uC2AC|\uB2E8\uC9C0|\uC5F0\uB9BD|\uD638\uD154|\uBCD1\uC6D0|\uD559\uAD50|\uD50C\uB77C\uC790|\uD504\uB77C\uC790|\uD68C\uAD00'
    $flat = '(?:\uC81C?(?:\uC9C0\uD558' + $b + '?)?[A-Za-z]?[0-9]{1,4}|[\uAC00-\uD558A-Za-z])(?:\uB3D9|\uD638|\uCE35)(?:' + $end + ')'
    # Behind the number: names of buildings in any number of words, up to the last flat, floor or block (PN-23). A word
    # with a particle or the end of a sentence is no part of a name, so what a sentence goes on with stays.
    $unit = '(?:\uC81C?(?:\uC9C0\uD558' + $b + '?)?[A-Za-z]?[0-9]{1,4}(?:\uB3D9|\uD638|\uCE35|\uB2E8\uC9C0|\uCC28)|[\uAC00-\uD558A-Za-z]\uB3D9|\uC9C0\uD558)'
    $gap = '(?:' + $b + '{0,2},' + $b + '{0,2}|' + $b + '{1,2})'
    $word = '(?!' + $any + '{0,14}(?:\uC5D0\uC11C|\uC5D0\uAC8C|\uD55C\uD14C|\uAE4C\uC9C0|\uBD80\uD130|\uC73C\uB85C|\uC2B5\uB2C8\uB2E4|\uC785\uB2C8\uB2E4|\uD569\uB2C8\uB2E4|\uC774\uACE0|\uC774\uBA70|\uD558\uACE0|\uD574\uC11C|\uC774\uB77C|\uB77C\uACE0|\uB2C8\uB2E4|\uC138\uC694|\uC5B4\uC694|\uC544\uC694|\uC740|\uB294|(?<!\uB9C8)\uC744|\uB97C|\uC640|\uACFC|\uC758|\uC5D0)(?!' + $any + '))' + $any + '[\uAC00-\uD7A3A-Za-z0-9.\u00B7&''-]{0,14}'
    $upTo = '(?:(?!' + $said + ')' + $gap + '?(?:' + $word + $gap + '){0,5}?' + $any + '{0,14}?' + $unit + '(?:(?:' + $building + ')|(?:' + $end + ')))'
    $brand = '\uD478\uB974\uC9C0\uC624|\uC790\uC774|\uB798\uBBF8\uC548|\uD790\uC2A4\uD14C\uC774\uD2B8|\uC544\uC774\uD30C\uD06C|\uB354\uC0F5|\uC774\uD3B8\uD55C\uC138\uC0C1|\uB86F\uB370\uCE90\uC2AC|\uC13C\uD2B8\uB7F4|\uD30C\uD06C|\uC2A4\uD018\uC5B4|\uB9C8\uC744|\uD0C0\uC6B4|\uBDF0|\uD790|\uC5D0\uBE44\uB274|\uC2DC\uD2F0|\uB9AC\uBC84|\uD3EC\uB808'
    $behind = '(?:' + $b + '{0,2},?' + $b + '{0,2}(?:\([^()\r\n]{1,40}\)|' + $flat + '|' + $any + '{1,15}(?:' + $building + '|' + $brand + ')(?:' + $b + '?[0-9]{1,2}(?:\uCC28|\uB2E8\uC9C0))?(?:' + $end + ')|[0-9]{1,4}-[0-9]{3,4}(?![-0-9])))'
    # A room number counts with whatever is written onto it, except where the word is another one ("line 2", "unit 3").
    $room = '(?:(?!' + $said + ')' + $gap + '?(?:' + $word + $gap + '){0,5}?' + $any + '{0,14}?[0-9]{1,4}\uD638(?=' + $ko + ')(?![\uC120\uAE30\uCC28\uC810\uBD09]))'
    $detail = '(?:' + $upTo + '{0,7}(?:' + $room + '|' + $behind + '{0,5}))'
    $start = '(?<![\uAC00-\uD7A3A-Za-z0-9])'
    $script:PcgRedactPlaceRx = @{
        # quick look: a road or neighbourhood with a number, a building with a flat
        Hint = New-PcgRedactRegex '[\uB85C\uAE38\uB3D9\uB9AC\uAC00][ \u00A0]{0,2}(?:\uC9C0\uD558 ?|\uC0B0 ?)?[0-9]|[0-9]\uB3D9[ \u00A0]{0,2}[0-9]'
        Full = New-PcgRedactRegex ($start + $region + '(?:' + $lot + $b + '{0,2}' + $number + '|' + $road + '(?![1-9]\uAC00)' + $b + '{0,2}' + $number + ')' + $detail)
        # without a region, or without a road, but with a flat
        Half = New-PcgRedactRegex ($start + '(?:' + $road + $b + '{0,2}' + $number + '(?=' + $b + '{0,2},?' + $b + '{0,2}(?:' + $any + '{2,15}' + $b + '{1,2})?(?:\uC81C?[0-9]{1,4}|[\uAC00-\uD558A-Z])(?:\uB3D9|\uD638)(?:(?!' + $ko + ')|(?=' + $said + ')))' +
            '|' + $region + '(?=(?:' + $any + '{1,15}' + $b + '{1,2}){0,2}[0-9]{1,4}\uB3D9' + $b + '{0,2}[0-9]{1,4}\uD638))')
    }
    return $script:PcgRedactPlaceRx
}

function Find-PcgRedactPlaces {
    # Findings like the detector. The addresses are remembered: the same text is looked for in the finished copy.
    param($State, [string]$Text)
    $out = New-Object 'System.Collections.Generic.List[object]'
    $rx = Get-PcgRedactPlaceRules
    if (-not $rx.Hint.IsMatch($Text)) { return , $out }
    $n = 0
    foreach ($m in $rx.Full.Matches($Text)) {
        if ((++$n % 2000) -eq 0) { Assert-PcgRedactTime $State }
        $size = $m.Value.TrimEnd([char[]]' ,').Length
        $out.Add(@{ type = 'ADDR'; start = $m.Index; length = $size; tier = 'possible'; rule_id = 'P-ADDR-02' })
        if ($size -ge 8) { [void]$State.Addresses.Add($m.Value.Substring(0, $size)) }
    }
    return , $out
}
