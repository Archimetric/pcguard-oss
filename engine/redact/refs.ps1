# refs.ps1 - names inside a document and everything that refers to them (PW-17, PW-18, Windows PowerShell 5.1).
#
# A sheet, a defined name, a table or a bookmark may be called after a person. The name and all its references get the
# same new one, "[marker word]_1" without brackets, so nothing points into the void:
#   formulas, also with several sheets (A:B!C1) and other workbooks ([1]A!C1), charts, sparklines, validation, the cell a
#   shape or a control shows, links to a place in the file, field codes
# A reference to a name that no longer exists is renamed like the others. Paths to other files, the sources of Power
# Query and of a mail merge are taken out: they hold folders and accounts, and nobody can search inside them.
# This file must stay pure ASCII. Dot-source fields.ps1 and recheck.ps1 first.

# Elements that hold a formula or a reference, in sheets, charts, drawings and form controls.
$PcgRedactFormulaElements = @('f', 'formula', 'formula1', 'formula2', 'FmlaLink', 'FmlaRange', 'FmlaGroup', 'FmlaTxbx', 'FmlaPict')
$PcgRedactRefAttributes = @{}
foreach ($n in @('location', 'textlink', 'fmlaLink', 'fmlaRange', 'fmlaGroup', 'fmlaTxbx', 'refersTo')) { $PcgRedactRefAttributes[$n] = $true }

# Names in a workbook that must be unique, or Excel refuses the file, and the attributes that repeat them. The value says
# how the new name is written: 'plain' as an identifier, 'field' like the heading of the column it belongs to, 'style'
# only when it is no name of a built-in format.
$PcgRedactNameAttributes = @{}
foreach ($n in @('name|slicerCacheDefinition', 'cache|slicer', 'name|slicer', 'name|timelineCacheDefinition', 'cache|timeline', 'name|timeline', 'name|timeslicer', 'name|pivotTableDefinition', 'name|pivotTable',
        'name|connection', 'name|queryTable', 'connection|modelTable', 'name|modelTable', 'name|protectedRange', 'name|scenario')) { $PcgRedactNameAttributes[$n] = 'plain' }
foreach ($n in @('name|cacheField', 'name|dataField', 'name|pivotField', 'sourceName|slicerCacheDefinition', 'sourceName|timelineCacheDefinition', 'formula|cacheField')) { $PcgRedactNameAttributes[$n] = 'field' }
foreach ($n in @('name|cellStyle', 'name|tableStyle', 'name|tableStyleInfo', 'name|pivotTableStyleInfo', 'name|pivotTableStyle')) { $PcgRedactNameAttributes[$n] = 'style' }

function Get-PcgRedactRefRules {
    if ($null -eq $script:PcgRedactRefRx) {
        $plain = '[^\s''!"#%&()*+,\-/;<=>?@\\^`{|}~\[\]:]+'
        $script:PcgRedactRefRx = @{
            # 'name'!  'a:b'!  '[1]name'!   name!  a:b!  [1]name!
            Ref = New-PcgRedactRegex ('''((?:[^'']|'''')+)''!|(?<![\p{L}\p{Nd}_.''\]\\])((?:\[[^\[\]]{1,250}\])?' + $plain + '(?::' + $plain + ')?)!')
            # what a field code names: a bookmark behind REF, PAGEREF, NOTEREF, GOTOBUTTON and the switches \l and \b (a
            # table of contents of one part), a style behind STYLEREF
            Code = New-PcgRedactRegex '(?:\\[lb]\s+|(?<![A-Za-z])(?:(?:PAGE|NOTE|STYLE)?REF|GOTOBUTTON)\s+)(?:"([^"]*)"|([^"\s\\]+))' -IgnoreCase
            Foreign = New-PcgRedactRegex '^\s*(LINK|INCLUDETEXT|INCLUDEPICTURE|INCLUDE|IMPORT|DDE|DDEAUTO|DATABASE|RD|HYPERLINK)(?![A-Za-z])' -IgnoreCase
            Quoted = New-PcgRedactRegex '"([^"]*)"'
            Local = New-PcgRedactRegex '^(?:file:|[A-Za-z]:|\\\\)|[\\/]users[\\/]' -IgnoreCase
            Bare = New-PcgRedactRegex '(?<![^\s"])(?:file:|[A-Za-z]:[\\/]|\\\\)[^\s"]+' -IgnoreCase
        }
    }
    return $script:PcgRedactRefRx
}

function New-PcgRedactNewNames {
    # Map: old name in lower case -> new name ('' = stays); Taken: names that exist; No: the last number used.
    return @{ Map = @{}; Taken = @{}; No = 0; Parts = @{} }
}

function Get-PcgRedactNewName {
    # The new name for one that holds a known value or personal data, always the same one; $null when it can stay.
    param($State, $Names, [string]$Old, [int]$Longest)
    if ($Old.Length -lt 2) { return $null }
    $key = $Old.ToLowerInvariant()
    $new = $Names.Map[$key]
    if ($null -ne $new) { if ($new.Length -eq 0) { return $null }; return $new }
    $Names.Map[$key] = ''
    $mask = New-PcgRedactMask $Old.Length
    $words = $Old.Replace('_', ' ')
    Add-PcgRedactFindings $State $mask $Old (Find-PcgRedactData $State $Old)
    Add-PcgRedactFindings $State $mask $Old (Find-PcgRedactNames $State $words)
    Add-PcgRedactFindings $State $mask $Old (Find-PcgRedactKnown $State $words)
    if ($mask.Starts.Count -eq 0) { return $null }
    Complete-PcgRedactMask $mask
    $text = Get-PcgRedactMasked $mask $Old 0 $Old.Length
    do {
        $Names.No++
        $new = $text
        foreach ($m in $State.Markers.Values) { $new = $new.Replace($m, $m.Trim([char[]]'[]') + '_' + $Names.No) }
        if ($new.Length -gt $Longest) { $new = $new.Substring(0, $Longest - 6).TrimEnd() + '_' + $Names.No }
    } while ($Names.Taken.ContainsKey($new.ToLowerInvariant()))
    $Names.Taken[$new.ToLowerInvariant()] = $true
    $Names.Map[$key] = $new
    # It may be asked for again under its new name.
    $Names.Map[$new.ToLowerInvariant()] = ''
    return $new
}

function Get-PcgRedactFieldName {
    # The new name of a pivot field: the masked text of its heading, with a number when another field has it already.
    # $null when it can stay. Fields: Map and Used of the whole workbook.
    param($State, $Fields, [string]$Old)
    if ($Old.Length -lt 2) { return $null }
    $key = $Old.ToLowerInvariant()
    if ($Fields.Map.ContainsKey($key)) { return $Fields.Map[$key] }
    $Fields.Map[$key] = $null
    $plain = Hide-PcgRedactMarkers $State $Old
    $mask = New-PcgRedactMask $Old.Length
    foreach ($found in @((Find-PcgRedactData $State $plain), (Find-PcgRedactNames $State $plain), (Find-PcgRedactKnown $State $plain))) { Add-PcgRedactFindings $State $mask $plain $found }
    if ($mask.Starts.Count -eq 0) { return $null }
    Complete-PcgRedactMask $mask
    $Fields.Map[$key] = Get-PcgRedactOnlyOne $State $Fields.Used (Get-PcgRedactMasked $mask $Old 0 $Old.Length)
    return $Fields.Map[$key]
}

function Rename-PcgRedactNameAttributes {
    # All attributes of $PcgRedactNameAttributes: the same old name becomes the same new one everywhere. Names = the map
    # of the defined names, because a slicer is a defined name too.
    param($State, $Pkg, $Contexts, $Names)
    $fields = @{ Map = @{}; Used = @{} }
    foreach ($ctx in $Contexts) {
        foreach ($p in $ctx.NameAttributes) {
            $key = $p[0].get_Value().ToLowerInvariant()
            if ($p[1] -ceq 'field') { $fields.Used[$key] = 2 } else { $Names.Taken[$key] = $true }
        }
    }
    foreach ($ctx in $Contexts) {
        foreach ($p in $ctx.NameAttributes) {
            $a = $p[0]
            $old = $a.get_Value()
            if ($a.get_LocalName() -ceq 'formula') { continue }
            if (($p[1] -ceq 'style') -and ($old -cnotmatch '[^\x00-\x7F]')) { continue }
            if ($p[1] -ceq 'field') { $new = Get-PcgRedactFieldName $State $fields $old } else { $new = Get-PcgRedactNewName $State $Names $old 200 }
            if ($null -eq $new) { continue }
            $a.set_Value($new)
            $Pkg.Changed[$ctx.Key] = $true
        }
    }
    # A calculated field: names of other fields, in quotes when they need them.
    foreach ($ctx in $Contexts) {
        foreach ($p in $ctx.NameAttributes) {
            if ($p[0].get_LocalName() -cne 'formula') { continue }
            $old = $p[0].get_Value()
            $new = $old
            foreach ($key in @($fields.Map.Keys | Where-Object { $null -ne $fields.Map[$_] } | Sort-Object -Property Length -Descending)) {
                $rx = New-PcgRedactRegex ("'" + [System.Text.RegularExpressions.Regex]::Escape($key.Replace("'", "''")) + "'|(?<![\p{L}\p{Nd}_.'])" + [System.Text.RegularExpressions.Regex]::Escape($key) + "(?![\p{L}\p{Nd}_.'])") -IgnoreCase
                $new = $rx.Replace($new, ("'" + $fields.Map[$key].Replace("'", "''") + "'").Replace('$', '$$'))
            }
            if ($new -cne $old) { $p[0].set_Value($new); $Pkg.Changed[$ctx.Key] = $true }
        }
    }
}

function Hide-PcgRedactRefs {
    # The same text with every sheet reference blanked: it is renamed, not masked.
    param([string]$Text)
    foreach ($m in (Get-PcgRedactRefRules).Ref.Matches($Text)) { $Text = $Text.Remove($m.Index, $m.Length).Insert($m.Index, (New-Object string ([char]32), $m.Length)) }
    return $Text
}

function Convert-PcgRedactRefs {
    # A formula with new sheet names in all its references.
    param($State, $Names, [string]$Text)
    $sb = $null
    $p = 0
    foreach ($m in (Get-PcgRedactRefRules).Ref.Matches($Text)) {
        $new = $Names.Parts[$m.Value]
        if ($null -eq $new) {
            $new = ''
            $quoted = $m.Groups[1].Success
            $inner = $m.Groups[2].Value
            if ($quoted) { $inner = $m.Groups[1].Value.Replace("''", "'") }
            $cut = $inner.LastIndexOf([char]93) + 1
            $front = $inner.Substring(0, $cut)
            $changed = $false
            # '[file.xlsx]name'! with the path in front, as Excel writes it for a closed workbook
            if (($front.Length -gt 5) -and ((Get-PcgRedactRefRules).Local.IsMatch($front) -or ((Find-PcgRedactNames $State $front).Count -gt 0) -or ((Find-PcgRedactKnown $State $front).Count -gt 0))) { $front = '[redacted.xlsx]'; $changed = $true }
            $list = @($inner.Substring($cut).Split([char]58))
            for ($i = 0; $i -lt $list.Length; $i++) {
                $one = Get-PcgRedactNewName $State $Names $list[$i] 31
                if ($null -ne $one) { $list[$i] = $one; $changed = $true }
            }
            if ($changed) { $new = "'" + ($front + ($list -join ':')).Replace("'", "''") + "'!" }
            $Names.Parts[$m.Value] = $new
        }
        if ($new.Length -eq 0) { continue }
        if ($null -eq $sb) { $sb = New-Object System.Text.StringBuilder }
        [void]$sb.Append($Text, $p, $m.Index - $p).Append($new)
        $p = $m.Index + $m.Length
    }
    if ($null -eq $sb) { return $Text }
    return $sb.Append($Text, $p, $Text.Length - $p).ToString()
}

function Convert-PcgRedactRefText {
    # A place in a workbook as links and shapes write it: a reference, a defined name, or a name that exists no more.
    param($State, $Names, $Defined, $Swap, [string]$Text)
    $new = $Text
    if ($Text.IndexOf([char]33) -ge 0) { $new = Convert-PcgRedactRefs $State $Names $Text }
    foreach ($s in $Swap) { $new = $s[0].Replace($new, $s[1]) }
    if ($new.IndexOf([char]33) -lt 0) { $other = Get-PcgRedactNewName $State $Defined $new.TrimStart([char]61) 200; if ($null -ne $other) { $new = $new.Substring(0, $new.Length - $new.TrimStart([char]61).Length) + $other } }
    return $new
}

function Set-PcgRedactLocalLinks {
    # Relationships that lead to a place in the same file ("#Name!A1", "#bookmark"). Convert = script block for the text.
    param($State, $Pkg, $Convert)
    foreach ($key in @($Pkg.ByName.Keys)) {
        if ((-not $key.EndsWith('.rels')) -or $key.StartsWith('_xmlsignatures') -or $Pkg.Removed.ContainsKey($key)) { continue }
        foreach ($r in (Get-PcgRedactPart $Pkg $key).get_DocumentElement().get_ChildNodes()) {
            if (($r.get_LocalName() -cne 'Relationship') -or (-not $r.GetAttribute('Target').StartsWith('#'))) { continue }
            $text = $r.GetAttribute('Target').Substring(1)
            try { $text = [Uri]::UnescapeDataString($text) } catch { }
            $new = & $Convert $text
            if ($new -ceq $text) { continue }
            [void]$r.SetAttribute('Target', '#' + [Uri]::EscapeUriString($new))
            $Pkg.Changed[$key] = $true
        }
    }
}

# ---------------------------------------------------------------- field codes and bookmarks

function Hide-PcgRedactCodeNames {
    # A field code with the bookmark it names blanked.
    param([string]$Text)
    foreach ($m in (Get-PcgRedactRefRules).Code.Matches($Text)) {
        foreach ($i in @(1, 2)) { $g = $m.Groups[$i]; if ($g.Success -and ($g.Length -gt 0)) { $Text = $Text.Remove($g.Index, $g.Length).Insert($g.Index, (New-Object string ([char]32), $g.Length)) } }
    }
    return $Text
}

function Rename-PcgRedactBookmarks {
    # Bookmarks, the links to them and the field codes that name them.
    param($State, $Pkg, $Contexts)
    $names = New-PcgRedactNewNames
    $State.Bookmarks = $names
    $found = New-Object 'System.Collections.Generic.List[object]'
    foreach ($ctx in $Contexts) {
        if ($ctx.Key -notmatch '^word/') { continue }
        foreach ($a in @($ctx.Doc.SelectNodes('//*[local-name()="bookmarkStart"]/@*[local-name()="name"]|//*[local-name()="hyperlink"]/@*[local-name()="anchor"]'))) {
            $names.Taken[$a.get_Value().ToLowerInvariant()] = $true
            $found.Add(@($ctx.Key, $a))
        }
    }
    # Styles: the name people see, the identifier, and every paragraph, run, table and style that refers to it. Names of
    # built-in styles are English and stay.
    foreach ($ctx in $Contexts) {
        if ($ctx.Key -notmatch '^word/') { continue }
        foreach ($a in $ctx.StyleAttributes) {
            if ($a.get_Value() -cnotmatch '[^\x00-\x7F]') { continue }
            $names.Taken[$a.get_Value().ToLowerInvariant()] = $true
            $found.Add(@($ctx.Key, $a))
        }
    }
    foreach ($f in $found) {
        $new = Get-PcgRedactNewName $State $names $f[1].get_Value() 40
        if ($null -ne $new) { $f[1].set_Value($new.Replace(' ', '_')); $Pkg.Changed[$f[0]] = $true }
    }
    Set-PcgRedactLocalLinks $State $Pkg { param($t) $n = Get-PcgRedactNewName $State $names $t 40; if ($null -ne $n) { $n.Replace(' ', '_') } else { $t } }
}

function Convert-PcgRedactCode {
    # A field code with new bookmark names and without paths to other files. What the field shows stays as it is.
    param($State, [string]$Text)
    $rx = Get-PcgRedactRefRules
    if ($null -ne $State.Bookmarks) {
        $all = @($rx.Code.Matches($Text))
        for ($i = $all.Count - 1; $i -ge 0; $i--) {
            $g = $all[$i].Groups[1]
            if (-not $g.Success) { $g = $all[$i].Groups[2] }
            $new = Get-PcgRedactNewName $State $State.Bookmarks $g.Value 40
            if ($null -ne $new) { $Text = $Text.Remove($g.Index, $g.Length).Insert($g.Index, $new.Replace(' ', '_')) }
        }
    }
    $m = $rx.Foreign.Match($Text)
    if (-not $m.Success) { return $Text }
    $kind = $m.Groups[1].Value.ToUpperInvariant()
    $any = (@('HYPERLINK', 'INCLUDEPICTURE') -cnotcontains $kind)
    $with = 'redacted'
    if ($kind -ceq 'HYPERLINK') { $with = 'about:blank' }
    $new = $Text
    $all = @($rx.Quoted.Matches($Text))
    for ($i = $all.Count - 1; $i -ge 0; $i--) {
        $g = $all[$i].Groups[1]
        # A second look must not find the same again.
        if (($g.Value -ceq $with) -or ($g.Length -eq 0)) { continue }
        if ($rx.Local.IsMatch($g.Value) -or ($any -and ($g.Value -match '[\\/]|\.[A-Za-z0-9]{2,5}$|='))) { $new = $new.Remove($g.Index, $g.Length).Insert($g.Index, $with) }
    }
    $new = $rx.Bare.Replace($new, '"' + $with + '"')
    if ($new -cne $Text) { $State.Notes.fields = $true }
    return $new
}

function Set-PcgRedactCodes {
    # All field codes: groups of text nodes that make one code, or the attribute of a simple field.
    param($State, $Pkg, $Contexts)
    foreach ($ctx in $Contexts) {
        foreach ($group in $ctx.Codes) {
            $text = -join @($group | ForEach-Object { $_.get_Value() })
            $new = Convert-PcgRedactCode $State $text
            if ($new -ceq $text) { continue }
            for ($i = 0; $i -lt $group.Count; $i++) { if ($i -eq 0) { $group[$i].set_Value($new) } else { $group[$i].set_Value('') } }
            $Pkg.Changed[$ctx.Key] = $true
        }
    }
}

# ---------------------------------------------------------------- where the data came from

function Remove-PcgRedactSources {
    # PW-18: the queries of Power Query (an archive inside an XML part) and the connection of a mail merge.
    param($State, $Pkg)
    foreach ($key in @($Pkg.ByName.Keys)) {
        if ($Pkg.Removed.ContainsKey($key)) { continue }
        if (($key -match '^customxml/item[0-9]*\.xml$') -and ((Get-PcgRedactPart $Pkg $key).get_DocumentElement().get_LocalName() -ceq 'DataMashup')) {
            $rels = $key.Substring(0, $key.LastIndexOf([char]47) + 1) + '_rels/' + $key.Substring($key.LastIndexOf([char]47) + 1) + '.rels'
            if ($Pkg.ByName.ContainsKey($rels)) {
                foreach ($r in @((Get-PcgRedactPart $Pkg $rels).get_DocumentElement().get_ChildNodes())) {
                    if (($r.get_LocalName() -cne 'Relationship') -or ($r.GetAttribute('TargetMode') -ceq 'External')) { continue }
                    $target = Resolve-PcgRedactTarget $rels $r.GetAttribute('Target')
                    if ($Pkg.ByName.ContainsKey($target)) { Remove-PcgRedactPart $Pkg $target }
                }
            }
            Remove-PcgRedactDrawing $Pkg $key
            $State.Notes.data = $true
        } elseif ($key -ceq 'word/settings.xml') {
            foreach ($e in @((Get-PcgRedactPart $Pkg $key).SelectNodes('//*[local-name()="mailMerge"]'))) { [void]$e.get_ParentNode().RemoveChild($e); $Pkg.Changed[$key] = $true; $State.Notes.merge = $true }
            $rels = 'word/_rels/settings.xml.rels'
            if (-not $Pkg.ByName.ContainsKey($rels)) { continue }
            foreach ($r in @((Get-PcgRedactPart $Pkg $rels).get_DocumentElement().get_ChildNodes())) {
                if (($r.get_LocalName() -cne 'Relationship') -or ($r.GetAttribute('Type') -notmatch '/(mailMerge[A-Za-z]*|recipientData)$')) { continue }
                if ($r.GetAttribute('TargetMode') -cne 'External') {
                    $target = Resolve-PcgRedactTarget $rels $r.GetAttribute('Target')
                    if ($Pkg.ByName.ContainsKey($target)) { Remove-PcgRedactPart $Pkg $target }
                }
                [void]$r.get_ParentNode().RemoveChild($r)
                $Pkg.Changed[$rels] = $true
                $State.Notes.merge = $true
            }
        }
    }
}

function Remove-PcgRedactConnections {
    # PW-18, PW-20: the connections of a workbook go with everything that refers to them: query tables, the marks of a
    # query in a sheet table, the source of a pivot table. A workbook with a data model cannot do without; there the
    # places the data came from are replaced by a neutral word.
    param($State, $Pkg)
    $keys = @($Pkg.ByName.Keys | Where-Object { (-not $Pkg.Removed.ContainsKey($_)) -and ([string]$Pkg.Types[$_]).EndsWith('connections+xml') })
    if ($keys.Count -eq 0) { return }
    $State.Notes.data = $true
    if (@($Pkg.ByName.Keys | Where-Object { $_ -match '^xl/model/' }).Count -gt 0) {
        foreach ($key in $keys) {
            foreach ($a in @((Get-PcgRedactPart $Pkg $key).SelectNodes('//@*[local-name()="sourceFile" or local-name()="odcFile" or local-name()="connection" or local-name()="command" or local-name()="localConnection" or local-name()="url"]'))) {
                if ($a.get_Value() -cne 'redacted') { $a.set_Value('redacted'); $Pkg.Changed[$key] = $true }
            }
        }
        return
    }
    foreach ($key in $keys) { Remove-PcgRedactDrawing $Pkg $key }
    $sheet = ''
    foreach ($key in @($Pkg.ByName.Keys)) {
        if ($Pkg.Removed.ContainsKey($key)) { continue }
        $type = [string]$Pkg.Types[$key]
        if ($type.EndsWith('queryTable+xml')) { Remove-PcgRedactDrawing $Pkg $key }
        elseif ($type.EndsWith('sheet.main+xml')) { foreach ($s in (Get-PcgRedactPart $Pkg $key).GetElementsByTagName('sheet', '*')) { $sheet = $s.GetAttribute('name'); break } }
    }
    foreach ($key in @($Pkg.ByName.Keys)) {
        if ($Pkg.Removed.ContainsKey($key)) { continue }
        $type = [string]$Pkg.Types[$key]
        if ($type.EndsWith('spreadsheetml.table+xml')) {
            $table = (Get-PcgRedactPart $Pkg $key).get_DocumentElement()
            foreach ($a in @('tableType', 'connectionId')) { if ($table.HasAttribute($a)) { $table.RemoveAttribute($a); $Pkg.Changed[$key] = $true } }
            foreach ($c in $table.GetElementsByTagName('tableColumn', '*')) { if ($c.HasAttribute('queryTableFieldId')) { $c.RemoveAttribute('queryTableFieldId'); $Pkg.Changed[$key] = $true } }
        } elseif ($type.EndsWith('pivotCacheDefinition+xml')) {
            $doc = Get-PcgRedactPart $Pkg $key
            foreach ($c in @($doc.GetElementsByTagName('cacheSource', '*'))) {
                if (-not $c.HasAttribute('connectionId')) { continue }
                $c.RemoveAttribute('connectionId')
                [void]$c.SetAttribute('type', 'worksheet')
                foreach ($x in @($c.get_ChildNodes())) { [void]$c.RemoveChild($x) }
                $w = $doc.CreateElement($c.get_Prefix(), 'worksheetSource', $c.get_NamespaceURI())
                [void]$w.SetAttribute('ref', 'A1:B2')
                [void]$w.SetAttribute('sheet', $sheet)
                [void]$c.AppendChild($w)
                $doc.get_DocumentElement().RemoveAttribute('refreshOnLoad')
                $Pkg.Changed[$key] = $true
            }
        }
    }
}

function Set-PcgRedactDistinct {
    # Entries of a list that must be different from each other get a number when masking made them equal (PW-20).
    param($State, $Pkg, $Contexts)
    $specs = @(@('dropDownList', 'listItem', 'displayText'), @('dropDownList', 'listItem', 'value'), @('comboBox', 'listItem', 'displayText'), @('comboBox', 'listItem', 'value'), @('ddList', 'listEntry', 'val'),
        @('items', 'item', 'n'), @('namedSheetViews', 'namedSheetView', 'name'), @('customWorkbookViews', 'customWorkbookView', 'name'))
    foreach ($ctx in $Contexts) {
        if ((-not $Pkg.Changed.ContainsKey($ctx.Key)) -or ($ctx.Key -match '^xl/(worksheets/sheet|sharedstrings|pivotcache)')) { continue }
        foreach ($spec in $specs) {
            foreach ($list in @($ctx.Doc.SelectNodes('//*[local-name()="' + $spec[0] + '"][*[local-name()="' + $spec[1] + '"]/@*[local-name()="' + $spec[2] + '"]]'))) {
                $used = @{}
                $attributes = @($list.SelectNodes('*[local-name()="' + $spec[1] + '"]/@*[local-name()="' + $spec[2] + '"]'))
                foreach ($a in $attributes) { if ((Hide-PcgRedactMarkers $State $a.get_Value()) -ceq $a.get_Value()) { $used[$a.get_Value().ToLowerInvariant()] = 2 } }
                foreach ($a in $attributes) {
                    if ((Hide-PcgRedactMarkers $State $a.get_Value()) -ceq $a.get_Value()) { continue }
                    $new = Get-PcgRedactOnlyOne $State $used $a.get_Value()
                    if ($new -cne $a.get_Value()) { $a.set_Value($new) }
                }
            }
        }
    }
}

function Repair-PcgRedactAttributes {
    # The re-check found a value the search does not look at: an identifier that is a name, such as the id of a drawing.
    # Every attribute with that value gets the same new one, in the whole part. Only from the second round on.
    param($State, $Pkg)
    $names = New-PcgRedactNewNames
    foreach ($key in @($Pkg.Docs.Keys)) {
        if ($Pkg.Removed.ContainsKey($key)) { continue }
        Assert-PcgRedactTime $State
        $doc = $Pkg.Docs[$key]
        [void](Get-PcgRecheckTexts '')
        $odd = @{}
        foreach ($m in $script:PcgRecheckRx.Value.Matches($doc.get_OuterXml())) {
            $v = $m.Groups[2].Value
            if (($v.Length -lt 2) -or $odd.ContainsKey($v)) { continue }
            if (-not ($v -cmatch '[\uAC00-\uD7A3\u4E00-\u9FFF]|[0-9]{7}')) { continue }
            $odd[$v] = (((Find-PcgRedactNames $State ($v.Replace('_', ' ')) $true).Count + (Find-PcgRedactKnown $State $v).Count) -gt 0)
        }
        if (@($odd.Values | Where-Object { $_ }).Count -eq 0) { continue }
        foreach ($a in @($doc.SelectNodes('//@*'))) {
            if (($a.get_Prefix() -ceq 'xmlns') -or $a.get_NamespaceURI().EndsWith('/relationships')) { continue }
            $new = Get-PcgRedactNewName $State $names $a.get_Value() 200
            if ($null -ne $new) { $a.set_Value($new.Replace(' ', '_')); $Pkg.Changed[$key] = $true }
        }
    }
}
