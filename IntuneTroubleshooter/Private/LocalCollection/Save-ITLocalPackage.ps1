function Copy-ITFolderTree {
    <#
    .SYNOPSIS
        Copies a folder's contents into an existing empty folder with .NET calls, so names holding '[' and ']' (as
        '(8) No Results - Error [0x80070001] ...' do) are never read as wildcards. A file already there is never replaced.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Copies only into the folder New-IntuneDiagnosticPackage has just created.')]
    [CmdletBinding()]
    param([Parameter(Mandatory)][string] $Source, [Parameter(Mandatory)][string] $Destination)
    foreach ($folder in [System.IO.Directory]::GetDirectories($Source)) {
        $target = Join-Path $Destination ([System.IO.Path]::GetFileName($folder))
        $null = [System.IO.Directory]::CreateDirectory($target)
        Copy-ITFolderTree -Source $folder -Destination $target
    }
    foreach ($file in [System.IO.Directory]::GetFiles($Source)) {
        [System.IO.File]::Copy($file, (Join-Path $Destination ([System.IO.Path]::GetFileName($file))), $false)
    }
}

function New-ITPackageZip {
    <#
    .SYNOPSIS
        Writes a folder into a new ZIP file, with '/' in entry names as Intune's ZIPs have. An existing file is never
        replaced.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Writes only into the run''s private folder.')]
    [CmdletBinding()]
    param([Parameter(Mandatory)][string] $Source, [Parameter(Mandatory)][string] $Path)
    Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem
    $stream = New-Object System.IO.FileStream($Path, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None)
    try {
        $archive = New-Object System.IO.Compression.ZipArchive($stream, [System.IO.Compression.ZipArchiveMode]::Create, $true)
        try {
            $root = $Source.TrimEnd('\') + '\'
            foreach ($folder in [System.IO.Directory]::GetDirectories($Source, '*', [System.IO.SearchOption]::AllDirectories)) {
                # Folders are listed too, so an empty item folder keeps its place, as in Intune's ZIPs.
                $null = $archive.CreateEntry($folder.Substring($root.Length).Replace('\', '/') + '/')
            }
            foreach ($file in [System.IO.Directory]::GetFiles($Source, '*', [System.IO.SearchOption]::AllDirectories)) {
                $entry = $archive.CreateEntry($file.Substring($root.Length).Replace('\', '/'), [System.IO.Compression.CompressionLevel]::Optimal)
                $reader = [System.IO.File]::OpenRead($file)
                try {
                    $output = $entry.Open()
                    try { $reader.CopyTo($output) } finally { $output.Dispose() }
                }
                finally { $reader.Dispose() }
            }
        }
        finally { $archive.Dispose() }
    }
    finally { $stream.Dispose() }
}

function Save-ITLocalFile {
    <#
    .SYNOPSIS
        Copies a finished file of this run (a package's ZIP, a report) from the private temporary folder to an output
        folder, as a new file that only the account of the run, SYSTEM and Administrators can read.
    .DESCRIPTION
        The output folder was checked before the collection (Resolve-ITOutputFolder); its path is checked again for links
        (reparse points) immediately before the file is created, and the file's own path just after. The file is created
        new, never replaced, and held open with no sharing while it gets its own access list (Protect-ITOutputItem) and
        then its bytes, so no other account can open it in between with the access the output folder would give it. A
        file left incomplete by a failure is removed.

        On a Mac, where opening a file without sharing keeps nobody out, the file is created for its owner only (mode
        600) in the same step, so it never has the access the folder's defaults would give it.
    .PARAMETER What
        What the file is, for the messages: 'ZIP' or 'report'.
    .OUTPUTS
        The full path of the new file.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'New-IntuneDiagnosticPackage asks ShouldProcess.')]
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)][string] $Source,
        [Parameter(Mandatory)][string] $OutputFolder,
        [Parameter(Mandatory)][string] $Name,
        [Parameter(Mandatory)][string] $What
    )
    $target = Join-Path $OutputFolder $Name
    $link = Test-ITReparsePath -Path $OutputFolder
    if ($link) { throw "'$link' became a link (reparse point) after the output folder was checked, so nothing was written there." }
    # Regression: the ZIP was copied first and protected after, so for a moment it had the folder's own access.
    # Setting an access list is not blocked by the no-sharing open (sharing covers reading, writing and deleting).
    if (Test-ITWindowsHost) { $stream = New-Object System.IO.FileStream($target, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None) }
    else {
        $options = New-Object System.IO.FileStreamOptions
        $options.Mode = [System.IO.FileMode]::CreateNew
        $options.Access = [System.IO.FileAccess]::Write
        $options.Share = [System.IO.FileShare]::None
        $options.UnixCreateMode = [System.IO.UnixFileMode]'UserRead, UserWrite'
        $stream = [System.IO.FileStream]::new($target, $options)
    }
    $complete = $false
    try {
        # Created through a link that appeared after the check above: removed below, as an incomplete file.
        $link = Test-ITReparsePath -Path $target
        if ($link) { throw "'$link' became a link (reparse point) while the $What was created, so nothing was written there." }
        Protect-ITOutputItem -Path $target
        $reader = [System.IO.File]::OpenRead($Source)
        try { $reader.CopyTo($stream) } finally { $reader.Dispose() }
        $stream.Flush()
        $complete = $true
    }
    finally {
        $stream.Dispose()
        if (-not $complete) {
            try { [System.IO.File]::Delete($target) }
            catch { Write-Warning "The incomplete $What '$target' could not be removed: $($_.Exception.Message)" }
        }
    }
    $target
}

function Save-ITLocalPackage {
    <#
    .SYNOPSIS
        Copies a collected package from the private temporary folder to the output folder, as a new folder or a new ZIP.
    .DESCRIPTION
        The target is created new: an existing folder or file of the same name is an error, never merged or replaced.
        The output folder was checked before the collection (Resolve-ITOutputFolder), which can take minutes, so it is
        checked again for links (reparse points) in its path immediately before the target is created, and the target's
        path once more just after: a folder that became a link in between is refused, and nothing is written through it.
        A new folder gets its own access list (Protect-ITOutputItem) before anything is copied into it, and is checked
        again (no link in its path, still empty) once protected, so another account cannot swap it in between. When any
        of that fails, the folder this run created is removed, only while it is empty and never recursively, and the
        reason is given; a folder that cannot be removed is named in the error. A ZIP is written in the private
        folder first, and then copied to the output folder with Save-ITLocalFile. A folder whose copy fails part-way is
        kept as it is, and the error says so.
    .OUTPUTS
        The full path of the kept folder or ZIP.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'New-IntuneDiagnosticPackage asks ShouldProcess.')]
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)][string] $Source,
        [Parameter(Mandatory)][string] $OutputFolder,
        [Parameter(Mandatory)][string] $Name,
        [switch] $Zip
    )
    # Regression: the output folder was checked only before the collection, so a folder swapped for a link (junction)
    # in the meantime had the ZIP written through it, and the folder check came only after the target was created.
    $refuseLink = {
        param([string] $Path, [string] $When)
        $link = Test-ITReparsePath -Path $Path
        if ($link) { throw "'$link' became a link (reparse point) $When, so nothing was written there." }
    }
    if ($Zip) {
        $staged = Join-Path ([System.IO.Path]::GetDirectoryName($Source)) "$Name.zip"
        New-ITPackageZip -Source $Source -Path $staged
        return (Save-ITLocalFile -Source $staged -OutputFolder $OutputFolder -Name "$Name.zip" -What 'ZIP')
    }
    $target = Join-Path $OutputFolder $Name
    if ([System.IO.Directory]::Exists($target) -or [System.IO.File]::Exists($target)) { throw "'$target' already exists, so nothing was written there." }
    & $refuseLink $OutputFolder 'after the output folder was checked'
    $null = New-Item -ItemType Directory -Path $target -ErrorAction Stop
    try {
        & $refuseLink $target 'while the package folder was prepared'
        Protect-ITOutputItem -Path $target
        & $refuseLink $target 'while the package folder was prepared'
        if (@([System.IO.Directory]::GetFileSystemEntries($target)).Count -ne 0) { throw "'$target' was not empty once prepared, so nothing was written there." }
    }
    catch {
        $reason = $_.Exception.GetBaseException().Message
        # Regression: the folder this run had created was left behind. Removed only while empty (not recursively): what
        # it holds then is not this run's. A link put in its place is removed as a link; what it points to is untouched.
        try { [System.IO.Directory]::Delete($target, $false) }
        catch { $reason = "$reason The folder '$target' that this run created could not be removed: $($_.Exception.GetBaseException().Message)" }
        throw $reason
    }
    try { Copy-ITFolderTree -Source $Source -Destination $target }
    catch { throw "The package was copied only in part to '$target', which is kept as it is: $($_.Exception.GetBaseException().Message)" }
    $target
}
