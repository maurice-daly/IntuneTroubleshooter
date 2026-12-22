function Get-ITCabinetEntry {
    <#
    .SYNOPSIS
        Lists the files in a cabinet (.cab) from its header, without expanding anything.
    .DESCRIPTION
        Reads CFHEADER and the CFFILE entries as described in the Microsoft Cabinet Format specification
        (https://learn.microsoft.com/previous-versions/bb417343(v=msdn.10)). File names and uncompressed sizes are stored
        uncompressed, so limits can be checked before expand.exe runs.

        Refuses a file that is not a cabinet, a cabinet that is part of a multi-cabinet set, more entries than
        -MaxEntries, or a total uncompressed size over -MaxBytes. Each entry is marked Safe only if its name has no folder
        part, passes Test-ITArchiveEntryName, has no wildcard, and is unique in the cabinet ignoring case. Each entry also
        carries CabinetFiles, the number of files in the cabinet, which Expand-ITCabinetEntry needs.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string] $Path,
        [int] $MaxEntries = 20000,
        [long] $MaxBytes = 16GB
    )
    $stream = New-Object System.IO.FileStream($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::Read)
    $reader = New-Object System.IO.BinaryReader($stream)
    try {
        $signature = $reader.ReadBytes(4)
        if ($signature.Length -ne 4 -or [System.Text.Encoding]::ASCII.GetString($signature) -ne 'MSCF') { throw "'$Path' is not a cabinet file." }
        $null = $reader.ReadUInt32()          # reserved1
        $null = $reader.ReadUInt32()          # cbCabinet
        $null = $reader.ReadUInt32()          # reserved2
        $filesOffset = $reader.ReadUInt32()   # coffFiles
        $null = $reader.ReadUInt32()          # reserved3
        $null = $reader.ReadBytes(2)          # versionMinor, versionMajor
        $folderCount = $reader.ReadUInt16()
        $fileCount = $reader.ReadUInt16()
        $flags = $reader.ReadUInt16()
        if ($flags -band 0x3) { throw "'$Path' is part of a multi-cabinet set, which is not supported." }
        if ($fileCount -gt $MaxEntries) { throw "'$Path' has $fileCount entries, more than the limit of $MaxEntries." }
        if ($filesOffset -ge $stream.Length) { throw "'$Path' has a damaged header." }

        $stream.Position = $filesOffset
        $latin1 = [System.Text.Encoding]::GetEncoding(28591)
        $entries = New-Object 'System.Collections.Generic.List[object]'
        $seen = @{}
        $total = [long]0
        for ($index = 0; $index -lt $fileCount; $index++) {
            $length = $reader.ReadUInt32()
            $null = $reader.ReadUInt32()      # uoffFolderStart
            $folder = $reader.ReadUInt16()
            $null = $reader.ReadUInt32()      # date and time
            $attributes = $reader.ReadUInt16()
            $bytes = New-Object 'System.Collections.Generic.List[byte]'
            while (($byte = $reader.ReadByte()) -ne 0) {
                $bytes.Add($byte)
                if ($bytes.Count -gt 1024) { throw "'$Path' has an entry name that is too long." }
            }
            $name = $(if ($attributes -band 0x80) { [System.Text.Encoding]::UTF8.GetString($bytes.ToArray()) } else { $latin1.GetString($bytes.ToArray()) })
            $total += $length
            $key = $name.ToLowerInvariant()
            $safe = $folder -lt $folderCount -and $name.IndexOfAny([char[]]'\/*?') -lt 0 -and (Test-ITArchiveEntryName -Name $name)
            if ($seen.ContainsKey($key)) { $safe = $false; $seen[$key].Safe = $false }
            $entry = [pscustomobject]@{ Name = $name; Length = [long]$length; Safe = $safe; CabinetFiles = [int]$fileCount }
            $seen[$key] = $entry
            $entries.Add($entry)
        }
        if ($total -gt $MaxBytes) { throw "'$Path' would expand to $total bytes, more than the limit of $MaxBytes." }
        $entries.ToArray()
    }
    catch [System.IO.EndOfStreamException] { throw "'$Path' has a damaged header." }
    finally { $reader.Dispose(); $stream.Dispose() }
}

function Expand-ITCabinetEntry {
    <#
    .SYNOPSIS
        Extracts one named file from a cabinet into an empty folder with Windows' expand.exe, and checks the result.
    .DESCRIPTION
        expand.exe is run from the Windows system folder by its full path, with the cabinet, the file name and the
        folder passed as separate arguments. The name must be a safe entry from Get-ITCabinetEntry. Afterwards the folder
        must hold exactly that one file, at the length the header gave; anything else is deleted and an error raised.

        expand.exe treats the destination differently by the number of files in the cabinet: for a cabinet with one file
        it is the name of the file to write (given a folder, it writes the file into it under the cabinet's own name),
        and for a cabinet with more it is the folder (given a file name, it writes nothing and still exits 0). So a
        one-file cabinet (CabinetFiles 1, from Get-ITCabinetEntry) gets the full path of the file, and any other the
        folder.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string] $Path,
        [Parameter(Mandatory)] $Entry,
        [Parameter(Mandatory)][string] $Destination
    )
    if (-not $Entry.Safe) { throw "Cabinet entry '$($Entry.Name)' has an unsafe or duplicate name." }
    $Destination = $Destination.TrimEnd('\', '/')
    if (@(Get-ChildItem -LiteralPath $Destination -Force).Count -ne 0) { throw "Folder '$Destination' is not empty." }

    $expand = Join-Path -Path ([System.Environment]::GetFolderPath('System')) -ChildPath 'expand.exe'
    $target = Join-Path -Path $Destination -ChildPath $Entry.Name
    $single = $null -ne $Entry.PSObject.Properties['CabinetFiles'] -and $Entry.CabinetFiles -eq 1
    $output = & $expand $Path "-F:$($Entry.Name)" $(if ($single) { $target } else { $Destination }) 2>&1
    $exitCode = $LASTEXITCODE
    $found = @(Get-ChildItem -LiteralPath $Destination -Force -Recurse)
    $ok = $exitCode -eq 0 -and $found.Count -eq 1 -and -not $found[0].PSIsContainer -and
        $found[0].FullName -eq $target -and $found[0].Length -eq $Entry.Length
    if (-not $ok) {
        Get-ChildItem -LiteralPath $Destination -Force | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
        throw "expand.exe could not extract '$($Entry.Name)' (exit code $exitCode): $(($output | Out-String).Trim())"
    }
    [pscustomobject]@{ Path = $target; Length = $Entry.Length }
}
