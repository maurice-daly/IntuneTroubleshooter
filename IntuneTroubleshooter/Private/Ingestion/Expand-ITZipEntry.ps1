function Open-ITZipArchive {
    <#
    .SYNOPSIS
        Opens a ZIP for reading after checking its entry count and the total size its entries claim.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string] $Path,
        [Parameter(Mandatory)][int] $MaxEntries,
        [Parameter(Mandatory)][long] $MaxBytes
    )
    Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem
    $archive = [System.IO.Compression.ZipFile]::OpenRead($Path)
    try {
        # Through the method behind the Entries property, as in Get-ITPackageListing: PowerShell gives nothing for a
        # property that throws, so a damaged list of entries would not be reported as what it is.
        try { $entries = $archive.get_Entries() }
        catch { throw "'$Path' cannot be read as a ZIP file: $($_.Exception.GetBaseException().Message)" }
        if ($entries.Count -gt $MaxEntries) { throw "'$Path' has $($entries.Count) entries, more than the limit of $MaxEntries." }
        $total = [long]0
        foreach ($entry in $entries) { $total += $entry.Length }
        if ($total -gt $MaxBytes) { throw "'$Path' would expand to $total bytes, more than the limit of $MaxBytes." }
    }
    catch { $archive.Dispose(); throw }
    $archive
}

function Expand-ITZipEntry {
    <#
    .SYNOPSIS
        Copies one entry of an open ZIP to a new file in an empty folder, refusing unsafe names and oversized output.
    .DESCRIPTION
        The entry's name must pass Test-ITArchiveEntryName. Only its last segment is used for the new file, which is
        created new (never overwritten). The copy stops with an error if the data is longer than the size the entry
        declares, so a misleading header cannot fill the disk, or if it would take the session past -RemainingBytes.
        Returns the new file's path and its length.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][System.IO.Compression.ZipArchive] $Archive,
        [Parameter(Mandatory)][string] $EntryName,
        [Parameter(Mandatory)][string] $Destination,
        [Parameter(Mandatory)][long] $RemainingBytes
    )
    if (-not (Test-ITArchiveEntryName -Name $EntryName)) { throw "Archive entry '$EntryName' has an unsafe name." }
    $entry = $Archive.GetEntry($EntryName)
    if ($null -eq $entry) { throw "Archive entry '$EntryName' was not found." }
    if ($entry.Length -gt $RemainingBytes) { throw "Extracting '$EntryName' ($($entry.Length) bytes) would exceed the size limit for one analysis." }

    $leaf = $EntryName.Replace('\', '/').Split('/')[-1]
    $target = Join-Path -Path $Destination -ChildPath $leaf
    $written = [long]0
    $created = $false
    $source = $entry.Open()
    try {
        $output = New-Object System.IO.FileStream($target, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
        $created = $true
        try {
            $buffer = New-Object byte[] 262144
            while (($read = $source.Read($buffer, 0, $buffer.Length)) -gt 0) {
                $written += $read
                if ($written -gt $entry.Length) { throw "Archive entry '$EntryName' holds more data than it declares." }
                $output.Write($buffer, 0, $read)
            }
        }
        finally { $output.Dispose() }
    }
    catch {
        if ($created) { Remove-Item -LiteralPath $target -Force -ErrorAction SilentlyContinue }
        throw
    }
    finally { $source.Dispose() }
    [pscustomobject]@{ Path = $target; Length = $written }
}
