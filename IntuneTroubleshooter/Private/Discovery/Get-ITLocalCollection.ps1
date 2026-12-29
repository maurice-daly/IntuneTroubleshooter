function Read-ITPackageText {
    <#
    .SYNOPSIS
        Reads one small text file of a package, from a folder or from inside the ZIP, without extracting anything.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] $Listing, [Parameter(Mandatory)] $File, [long] $MaxBytes = 4MB)
    if ($File.Length -gt $MaxBytes) { throw "'$($File.Path)' is larger than $([Math]::Round($MaxBytes / 1MB)) MB, so it was not read." }
    if ($Listing.SourceType -eq 'Folder') { return Read-ITTextFile -Path $File.Location }
    Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem
    $zip = [System.IO.Compression.ZipFile]::OpenRead($Listing.Path)
    try {
        $entry = $zip.GetEntry($File.Location)
        if ($null -eq $entry) { throw "'$($File.Path)' is no longer in the ZIP." }
        if ($entry.Length -gt $MaxBytes) { throw "'$($File.Path)' is larger than $([Math]::Round($MaxBytes / 1MB)) MB, so it was not read." }
        $stream = $entry.Open()
        try {
            # Read in blocks and stopped at the limit, as Expand-ITZipEntry does: the entry's data can be longer than
            # the size it declares (Windows PowerShell 5.1 reads all of it), and a small ZIP can hold gigabytes.
            $buffer = New-Object System.IO.MemoryStream
            $block = New-Object byte[] 81920
            while (($count = $stream.Read($block, 0, $block.Length)) -gt 0) {
                $buffer.Write($block, 0, $count)
                if ($buffer.Length -gt $MaxBytes) { throw "'$($File.Path)' holds more than it declares, so it was not read." }
            }
            $bytes = $buffer.ToArray()
        }
        finally { $stream.Dispose() }
    }
    finally { $zip.Dispose() }
    # As Get-ITTextEncoding decides for a file: a byte order mark, else UTF-8 when valid, else Latin-1.
    if ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF) { return (New-Object System.Text.UTF8Encoding($false)).GetString($bytes, 3, $bytes.Length - 3) }
    if ($bytes.Length -ge 2 -and $bytes[0] -eq 0xFF -and $bytes[1] -eq 0xFE) { return (New-Object System.Text.UnicodeEncoding($false, $false)).GetString($bytes, 2, $bytes.Length - 2) }
    if ($bytes.Length -ge 2 -and $bytes[0] -eq 0xFE -and $bytes[1] -eq 0xFF) { return (New-Object System.Text.UnicodeEncoding($true, $false)).GetString($bytes, 2, $bytes.Length - 2) }
    # Not valid UTF-8 is an expected outcome, not a failure: the text is then read as Latin-1, as said above.
    try { (New-Object System.Text.UTF8Encoding($false, $true)).GetString($bytes) }
    catch [System.Text.DecoderFallbackException] { [System.Text.Encoding]::GetEncoding(28591).GetString($bytes) }
}

function Get-ITLocalCollection {
    <#
    .SYNOPSIS
        The record of a package collected on the device (IntuneTroubleshooter-LocalCollection), read and checked, or
        nothing for a package from Intune.
    .DESCRIPTION
        Reads collection.json with Read-ITLocalCollectionRecord, and lists the endpoint test files (connectivity/*.json)
        beside it. A record that cannot be read is returned with its Error, never dropped: a package that says it was
        collected locally is never shown as if it came from Intune.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Listing, [AllowNull()] $Item)
    if ($null -eq $Item) { return }
    $folder = $script:ITLocalRecordFolder
    $recordFile = @($Item.Files | Where-Object { $_.Path -ceq "$folder/collection.json" }) | Select-Object -First 1
    $text = $null
    $failure = $null
    if (-not $recordFile) { $failure = "$folder/collection.json is missing." }
    else {
        try { $text = Read-ITPackageText -Listing $Listing -File $recordFile -MaxBytes 4MB }
        catch { $failure = "$folder/collection.json could not be read: $(Format-ITFoundValue $_.Exception.GetBaseException().Message 300)" }
    }
    $record = $(if ($null -ne $text) { Read-ITLocalCollectionRecord -Text $text -SourceName "$folder/collection.json" } else { Read-ITLocalCollectionRecord -Text '' -SourceName "$folder/collection.json" })
    if ($failure) { $record.Error = $failure }
    $checks = @($Item.Files | Where-Object { $_.Path -cmatch "^$([regex]::Escape($folder))/connectivity/[^/]+\.json$" } | ForEach-Object { $_.Path } | Sort-Object)
    Add-Member -InputObject $record -NotePropertyName ConnectivityFiles -NotePropertyValue ([string[]]$checks)
    $record
}
