# output.ps1 - raw UTF-8 writers for stdout and stderr (Windows PowerShell 5.1).
#
# Windows PowerShell re-encodes host output with the console code page, which
# turns Korean text into mojibake when stdout is a pipe. Writing the UTF-8 bytes
# straight to the standard streams avoids that.
# This file must stay pure ASCII.

function Write-PcgStdoutUtf8 {
    # One text + "\n" to stdout as UTF-8 bytes without BOM. If the raw stream is
    # not available (Constrained Language Mode), falls back to Write-Output.
    param([AllowNull()][AllowEmptyString()][string]$Text)
    try {
        $encoding = New-Object System.Text.UTF8Encoding($false)
        $bytes = $encoding.GetBytes($Text + "`n")
        $stream = [Console]::OpenStandardOutput()
        $stream.Write($bytes, 0, $bytes.Length)
        $stream.Flush()
    } catch {
        Write-Output $Text
    }
}

function Write-PcgStderrLine {
    # One line to stderr as UTF-8 bytes. Fallbacks: [Console]::Error, then nothing.
    param([AllowNull()][AllowEmptyString()][string]$Text)
    try {
        $encoding = New-Object System.Text.UTF8Encoding($false)
        $bytes = $encoding.GetBytes($Text + "`n")
        $stream = [Console]::OpenStandardError()
        $stream.Write($bytes, 0, $bytes.Length)
        $stream.Flush()
        return
    } catch { }
    try {
        [Console]::Error.WriteLine($Text)
    } catch { }
}
