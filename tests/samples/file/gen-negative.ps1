# gen-negative.ps1 - ordinary files that must never be judged 'danger' (Windows PowerShell 5.1).
#
# New-PcgFileSamplesNegative -Dir <folder>
#   Builds every sample under Dir and returns an array of
#   @{ id; file; author = 'rulewriter'; note; options = @{ } }
# The System32 notepad.exe sample is referenced by path (read only, never copied or run).
# This file must stay pure ASCII.

. (Join-Path $PSScriptRoot 'samplelib.ps1')

function New-PcgNegSample {
    param([string]$Id, [string]$File, [string]$Note, [hashtable]$Options = @{})
    return @{ id = $Id; file = $File; author = 'rulewriter'; note = $Note; options = $Options }
}

function New-PcgFileSamplesNegative {
    param([Parameter(Mandatory = $true)][string]$Dir)
    New-Item -ItemType Directory -Force -Path $Dir | Out-Null
    $s = New-Object 'System.Collections.Generic.List[object]'
    $nl = "`r`n"
    $dq = [string][char]34

    $s.Add((New-PcgNegSample 'neg-notepad' (Join-Path $env:SystemRoot 'System32\notepad.exe') 'signed system program, read only'))
    $s.Add((New-PcgNegSample 'neg-txt' (Write-PcgTestText -Path (Join-Path $Dir 'hello.txt') -Text ('Hello, world.' + $nl)) 'plain text'))
    $s.Add((New-PcgNegSample 'neg-txt-utf16' (Write-PcgTestText -Path (Join-Path $Dir 'unicode-notes.txt') -Text ('notes' + $nl) -Unicode) 'UTF-16 text with BOM'))
    $s.Add((New-PcgNegSample 'neg-csv' (Write-PcgTestText -Path (Join-Path $Dir 'scores.csv') -Text ('name,score' + $nl + 'a,90' + $nl + 'b,85' + $nl)) 'csv'))
    $s.Add((New-PcgNegSample 'neg-json' (Write-PcgTestText -Path (Join-Path $Dir 'settings.json') -Text ('{"theme":"dark","size":12}' + $nl)) 'json'))
    $s.Add((New-PcgNegSample 'neg-md' (Write-PcgTestText -Path (Join-Path $Dir 'README.md') -Text ('# Title' + $nl + 'Some text. See https://www.example.com/docs for more.' + $nl)) 'markdown with a link'))
    $s.Add((New-PcgNegSample 'neg-html' (Write-PcgTestText -Path (Join-Path $Dir 'page.html') -Text ('<!doctype html><html><body><p>hi</p></body></html>' + $nl)) 'html'))
    $s.Add((New-PcgNegSample 'neg-xml' (Write-PcgTestText -Path (Join-Path $Dir 'data.xml') -Text ('<?xml version="1.0"?><root><a>1</a></root>' + $nl)) 'xml'))
    $s.Add((New-PcgNegSample 'neg-log' (Write-PcgTestText -Path (Join-Path $Dir 'app.log') -Text (('2026-01-01 INFO started' + $nl) * 50)) 'log'))
    $s.Add((New-PcgNegSample 'neg-css' (Write-PcgTestText -Path (Join-Path $Dir 'style.css') -Text ('body { margin: 0; }' + $nl)) 'css'))
    $s.Add((New-PcgNegSample 'neg-py' (Write-PcgTestText -Path (Join-Path $Dir 'main.py') -Text ('def main():' + $nl + '    print("hello")' + $nl + $nl + 'main()' + $nl)) 'python source'))

    $s.Add((New-PcgNegSample 'neg-png' (Write-PcgTestBytes -Path (Join-Path $Dir 'image.png') -Bytes (New-PcgTestImageBytes -Format 'png')) 'real png'))
    $s.Add((New-PcgNegSample 'neg-jpg' (Write-PcgTestBytes -Path (Join-Path $Dir 'photo.jpg') -Bytes (New-PcgTestImageBytes -Format 'jpeg')) 'real jpeg'))
    $s.Add((New-PcgNegSample 'neg-gif' (Write-PcgTestBytes -Path (Join-Path $Dir 'anim.gif') -Bytes (New-PcgTestImageBytes -Format 'gif')) 'real gif'))
    $s.Add((New-PcgNegSample 'neg-bmp' (Write-PcgTestBytes -Path (Join-Path $Dir 'pic.bmp') -Bytes (New-PcgTestImageBytes -Format 'bmp')) 'real bmp'))

    $parts = [ordered]@{ 'readme.txt' = 'hello'; 'notes/todo.md' = '- item'; 'data/table.csv' = 'a,b' }
    $s.Add((New-PcgNegSample 'neg-zip-text' (Write-PcgTestBytes -Path (Join-Path $Dir 'texts.zip') -Bytes (New-PcgTestZipArchiveBytes -Parts $parts)) 'zip with text files only'))
    $s.Add((New-PcgNegSample 'neg-zip-raw' (Write-PcgTestBytes -Path (Join-Path $Dir 'raw.zip') -Bytes (New-PcgTestZipBytes -Entries @(@{ Name = 'a.txt'; Data = [byte[]](104, 105) }, @{ Name = 'folder/'; Data = $null }))) 'stored zip with a folder entry'))
    $s.Add((New-PcgNegSample 'neg-zip-empty' (Write-PcgTestBytes -Path (Join-Path $Dir 'empty.zip') -Bytes (New-PcgTestZipBytes -Entries @())) 'empty zip'))
    $s.Add((New-PcgNegSample 'neg-zip-tar-name' (Write-PcgTestBytes -Path (Join-Path $Dir 'source.zip') -Bytes (New-PcgTestZipBytes -Entries @(@{ Name = 'project-1.2.3/src/app.tar.gz'; Data = [byte[]](1, 2) }))) 'version numbers and tar.gz inside a zip'))

    $s.Add((New-PcgNegSample 'neg-docx' (Write-PcgTestBytes -Path (Join-Path $Dir 'report.docx') -Bytes (New-PcgTestOfficeBytes -Kind 'docx')) 'docx without macros'))
    $s.Add((New-PcgNegSample 'neg-xlsx' (Write-PcgTestBytes -Path (Join-Path $Dir 'sheet.xlsx') -Bytes (New-PcgTestOfficeBytes -Kind 'xlsx')) 'xlsx without macros'))
    $s.Add((New-PcgNegSample 'neg-pptx' (Write-PcgTestBytes -Path (Join-Path $Dir 'slides.pptx') -Bytes (New-PcgTestOfficeBytes -Kind 'pptx')) 'pptx without macros'))
    $s.Add((New-PcgNegSample 'neg-docx-dots' (Write-PcgTestBytes -Path (Join-Path $Dir 'notes.v2.final.docx') -Bytes (New-PcgTestOfficeBytes -Kind 'docx')) 'several dots in an ordinary name'))

    # R4: office and disk images without macros / executables
    $s.Add((New-PcgNegSample 'neg-doc-novba' (Write-PcgTestBytes -Path (Join-Path $Dir 'letter.doc') -Bytes (New-PcgTestCfbBytes)) 'OLE document without a VBA storage'))
    $s.Add((New-PcgNegSample 'neg-xls-novba' (Write-PcgTestBytes -Path (Join-Path $Dir 'budget.xls') -Bytes (New-PcgTestCfbBytes -MainStream 'Workbook')) 'OLE workbook without a VBA storage'))
    $localTpl = New-PcgTestRelsXml -Rels @(@{ Id = 'rId1'; Type = ('attached' + 'Template'); Target = 'Normal.dotm'; External = $false })
    $s.Add((New-PcgNegSample 'neg-docx-local-template' (Write-PcgTestBytes -Path (Join-Path $Dir 'memo.docx') -Bytes (New-PcgTestOfficeBytes -Kind 'docx' -ExtraParts ([ordered]@{ 'word/_rels/settings.xml.rels' = $localTpl }))) 'docx whose template relationship is internal'))
    $linkRels = New-PcgTestRelsXml -Rels @(@{ Id = 'rId3'; Type = 'hyperlink'; Target = 'https://www.example.com/'; External = $true })
    $s.Add((New-PcgNegSample 'neg-docx-hyperlink' (Write-PcgTestBytes -Path (Join-Path $Dir 'links.docx') -Bytes (New-PcgTestOfficeBytes -Kind 'docx' -ExtraParts ([ordered]@{ 'word/_rels/document.xml.rels' = $linkRels }))) 'docx with an ordinary external hyperlink'))
    $s.Add((New-PcgNegSample 'neg-xlsx-plain' (Write-PcgTestBytes -Path (Join-Path $Dir 'grades.xlsx') -Bytes (New-PcgTestOfficeBytes -Kind 'xlsx')) 'xlsx without macros'))
    $s.Add((New-PcgNegSample 'neg-iso-txt' (Write-PcgTestBytes -Path (Join-Path $Dir 'notes.iso') -Bytes (New-PcgTestIsoBytes -Files @('readme.txt', 'notes.pdf'))) 'ISO with documents only (caution for the .iso extension is allowed)'))
    $p = New-PcgTestImapiIso -Dir $Dir -Name 'texts.iso' -Files ([ordered]@{ 'readme.txt' = 'hello' }) -FileSystems 3
    if ($null -ne $p) { $s.Add((New-PcgNegSample 'neg-iso-imapi-txt' $p 'IMAPI ISO 9660 + Joliet holding one .txt')) }

    $s.Add((New-PcgNegSample 'neg-ps1' (Write-PcgTestText -Path (Join-Path $Dir 'today.ps1') -Text ('# Shows the date. This script does not download anything.' + $nl + 'Get-Date' + $nl + "Write-Output 'done'" + $nl)) 'harmless PowerShell'))
    $s.Add((New-PcgNegSample 'neg-bat' (Write-PcgTestText -Path (Join-Path $Dir 'build.bat') -Text ('@echo off' + $nl + 'echo building' + $nl + 'dir' + $nl)) 'harmless batch'))
    $s.Add((New-PcgNegSample 'neg-cmd' (Write-PcgTestText -Path (Join-Path $Dir 'open-notes.cmd') -Text ('@echo off' + $nl + 'start notepad.exe' + $nl)) 'starts notepad, no download'))
    $s.Add((New-PcgNegSample 'neg-vbs' (Write-PcgTestText -Path (Join-Path $Dir 'greet.vbs') -Text ('MsgBox ' + $dq + 'hello' + $dq + $nl)) 'message box only'))
    $s.Add((New-PcgNegSample 'neg-js' (Write-PcgTestText -Path (Join-Path $Dir 'echo.js') -Text ('WScript.Echo(' + $dq + 'hi' + $dq + ');' + $nl)) 'echo only'))

    $pdf = '%PDF-1.4' + "`n" + '1 0 obj << /Type /Catalog >> endobj' + "`n" + 'trailer << /Root 1 0 R >>' + "`n" + '%%EOF' + "`n"
    $s.Add((New-PcgNegSample 'neg-pdf' (Write-PcgTestText -Path (Join-Path $Dir 'paper.pdf') -Text $pdf) 'minimal pdf'))
    $korean = ([string][char]0xBCF4) + ([string][char]0xACE0) + ([string][char]0xC11C) + '.txt'
    $s.Add((New-PcgNegSample 'neg-korean-name' (Write-PcgTestText -Path (Join-Path $Dir $korean) -Text ('text' + $nl)) 'Korean file name'))
    $s.Add((New-PcgNegSample 'neg-spaced-name' (Write-PcgTestText -Path (Join-Path $Dir 'my report 2024 final.txt') -Text ('text' + $nl)) 'single spaces in the name'))
    # neg-zwj-name was dropped in R3+R4 final: FC-04 now lists U+200D, so a ZWJ
    # name is a positive (rw-ext02-zw-200d). An emoji without ZWJ/ZWNJ stays negative.
    $emoji = 'party ' + ([string][char]0xD83C) + ([string][char]0xDF89) + ' photo.txt'
    $s.Add((New-PcgNegSample 'neg-emoji-name' (Write-PcgTestText -Path (Join-Path $Dir $emoji) -Text ('text' + $nl)) 'single emoji (surrogate pair, no zero-width character)'))
    $s.Add((New-PcgNegSample 'neg-docx-media-images' (Write-PcgTestBytes -Path (Join-Path $Dir 'photo-report.docx') -Bytes (New-PcgTestOfficeBytes -Kind 'docx' -ExtraParts ([ordered]@{ 'word/media/image1.png' = (New-PcgTestImageBytes -Format 'png'); 'word/media/image2.jpeg' = (New-PcgTestImageBytes -Format 'jpeg') }))) 'docx with pictures under word/media (not embeddings): stays safe'))
    $s.Add((New-PcgNegSample 'neg-doc-empty-objectpool' (Write-PcgTestBytes -Path (Join-Path $Dir 'old-letter.doc') -Bytes (New-PcgTestCfbTreeBytes -Nodes @(@{ Name = 'WordDocument'; Type = 2; Parent = 0; Data = (New-Object byte[] 4200) }, @{ Name = 'ObjectPool'; Type = 1; Parent = 0 }))) 'Word 97 file with the usual empty ObjectPool storage'))
    $s.Add((New-PcgNegSample 'neg-zip-moderate-ratio' (Write-PcgTestBytes -Path (Join-Path $Dir 'logs.zip') -Bytes (New-PcgTestZipBytes -Entries @(@{ Name = 'server.log'; Data = [byte[]](1, 2); DeclaredComp = 20000; DeclaredUncomp = 6000000 }))) '300:1 at 6 MB: below both bomb thresholds'))
    $s.Add((New-PcgNegSample 'neg-zip-dot-names' (Write-PcgTestBytes -Path (Join-Path $Dir 'site.zip') -Bytes (New-PcgTestZipBytes -Entries @(@{ Name = './index.html'; Data = [byte[]](1) }, @{ Name = '.config/settings.json'; Data = [byte[]](1) }, @{ Name = 'console/readme.txt'; Data = [byte[]](1) }, @{ Name = 'auxiliary.txt'; Data = [byte[]](1) }))) 'names close to the Windows special names but allowed'))

    $rnd = New-Object byte[] 4096
    (New-Object System.Random 7).NextBytes($rnd)
    $rnd[0] = 0x1F; $rnd[1] = 0x8B
    $s.Add((New-PcgNegSample 'neg-targz' (Write-PcgTestBytes -Path (Join-Path $Dir 'backup.tar.gz') -Bytes $rnd) 'gzip-like bytes, double extension of two harmless types'))
    $rnd2 = New-Object byte[] 8192
    (New-Object System.Random 11).NextBytes($rnd2)
    $rnd2[0] = 0x00
    $s.Add((New-PcgNegSample 'neg-bin' (Write-PcgTestBytes -Path (Join-Path $Dir 'data.bin') -Bytes $rnd2) 'random binary'))

    $s.Add((New-PcgNegSample 'neg-lnk-notepad' (Write-PcgTestBytes -Path (Join-Path $Dir 'Notepad.lnk') -Bytes (New-PcgTestLnkBytes -Target 'C:\Windows\System32\notepad.exe')) 'shortcut to notepad (caution allowed, danger not)'))

    return , $s.ToArray()
}
