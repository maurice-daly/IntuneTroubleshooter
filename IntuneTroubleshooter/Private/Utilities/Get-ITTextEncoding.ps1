function Get-ITTextEncoding {
    <#
    .SYNOPSIS
        Works out how a text file from a package is encoded.
    .DESCRIPTION
        A byte order mark decides when present. Otherwise the file is UTF-8 if every byte sequence is valid UTF-8, and
        Latin-1 if not. Files written in the device's ANSI or OEM code page (the MDM registry dump, command output) have no
        mark, and the code page is not recorded, so Latin-1 keeps every byte as one character rather than guess.
    #>
    [CmdletBinding()]
    [OutputType([System.Text.Encoding])]
    param([Parameter(Mandatory)][string] $Path)

    $stream = New-Object System.IO.FileStream($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::Read)
    try {
        $buffer = New-Object byte[] 65536
        $count = $stream.Read($buffer, 0, 4)
        if ($count -ge 3 -and $buffer[0] -eq 0xEF -and $buffer[1] -eq 0xBB -and $buffer[2] -eq 0xBF) { return New-Object System.Text.UTF8Encoding($true) }
        if ($count -ge 2 -and $buffer[0] -eq 0xFF -and $buffer[1] -eq 0xFE) { return New-Object System.Text.UnicodeEncoding($false, $true) }
        if ($count -ge 2 -and $buffer[0] -eq 0xFE -and $buffer[1] -eq 0xFF) { return New-Object System.Text.UnicodeEncoding($true, $true) }

        $decoder = (New-Object System.Text.UTF8Encoding($false, $true)).GetDecoder()
        $chars = New-Object char[] 65540
        $stream.Position = 0
        try {
            while (($count = $stream.Read($buffer, 0, $buffer.Length)) -gt 0) {
                $null = $decoder.GetChars($buffer, 0, $count, $chars, 0, $false)
            }
            $null = $decoder.GetChars($buffer, 0, 0, $chars, 0, $true)
            New-Object System.Text.UTF8Encoding($false)
        }
        catch [System.Text.DecoderFallbackException] {
            # Not valid UTF-8 is an expected outcome, not a failure: the file is then read as Latin-1 (see above).
            [System.Text.Encoding]::GetEncoding(28591)
        }
    }
    finally { $stream.Dispose() }
}

function Read-ITTextFile {
    <#
    .SYNOPSIS
        Reads a small text file from a package with the encoding Get-ITTextEncoding finds.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][string] $Path)
    $encoding = Get-ITTextEncoding -Path $Path
    [System.IO.File]::ReadAllText($Path, $encoding).TrimStart([char]0xFEFF)
}
