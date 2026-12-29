function Get-ITPackageListing {
    <#
    .SYNOPSIS
        Lists the files in a diagnostic ZIP or folder, and reads its manifest. Nothing is extracted or changed.
    .DESCRIPTION
        Returns the source type, the manifest text, the items (top-level names such as '(64) FoldersFiles ...') with their
        files, and every file with its path relative to the package root. The root is the folder holding results.xml, so
        a package inside one extra folder works too. Paths use '/'.

        ZIP entries whose names are unsafe (see Test-ITArchiveEntryName) are left out and counted. A ZIP with more
        entries than -MaxEntries is refused. A folder that cannot be listed, and a results.xml that cannot be read or is
        over 10 MB, do not stop the listing: each is in Problems with its path and the reason.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string] $Path,
        [ValidateRange(1, [int]::MaxValue)][int] $MaxEntries = 200000
    )

    $maxManifestBytes = 10MB
    $files = New-Object 'System.Collections.Generic.List[object]'
    $folders = New-Object 'System.Collections.Generic.List[string]'
    $manifests = @{}
    # Every results.xml found, read or not: the one closest to the top is the package's own even when it could not be
    # read, so a readable copy deeper down is never taken for it.
    $manifestsFound = New-Object 'System.Collections.Generic.List[string]'
    $unsafe = New-Object 'System.Collections.Generic.List[string]'
    # What could not be read, each with its path and the reason; Get-ITPackageArtifact makes them limitations.
    $problems = New-Object 'System.Collections.Generic.List[string]'
    $declared = [long]0

    if (Test-Path -LiteralPath $Path -PathType Container) {
        $sourceType = 'Folder'
        $root = (Get-Item -LiteralPath $Path -Force).FullName.TrimEnd('\', '/')
        $listErrors = $null
        foreach ($item in Get-ChildItem -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue -ErrorVariable listErrors) {
            $relative = $item.FullName.Substring($root.Length + 1).Replace('\', '/')
            if ($item.PSIsContainer) { $folders.Add($relative); continue }
            $files.Add([pscustomobject]@{ FullPath = $relative; Location = $item.FullName; Length = [long]$item.Length })
            $declared += $item.Length
            if ($item.Name -eq 'results.xml') {
                $manifestsFound.Add($relative)
                if ($item.Length -gt $maxManifestBytes) { $problems.Add("'$relative' was not read: it is larger than $($maxManifestBytes / 1MB) MB."); continue }
                try { $manifests[$relative] = [System.IO.File]::ReadAllText($item.FullName) }
                catch { $problems.Add("'$relative' could not be read: $($_.Exception.GetBaseException().Message)") }
            }
        }
        # Get-ChildItem goes on past a folder it cannot open; each such folder is reported, not left out silently.
        foreach ($listError in @($listErrors)) {
            if ($null -ne $listError) { $problems.Add("Part of the package could not be listed, so its files are not read: $($listError.Exception.Message)") }
        }
    }
    else {
        $sourceType = 'Zip'
        Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem
        try { $zip = [System.IO.Compression.ZipFile]::OpenRead($Path) }
        catch { throw "'$Path' cannot be read as a ZIP file: $($_.Exception.GetBaseException().Message)" }
        try {
            # The list of entries is read here, through the method behind the Entries property: PowerShell gives nothing
            # for a property that throws, so a ZIP whose list of entries is damaged would otherwise read as one without
            # entries, or fail on the next line with an error that says nothing of the ZIP.
            try { $zipEntries = $zip.get_Entries() }
            catch { throw "'$Path' cannot be read as a ZIP file: $($_.Exception.GetBaseException().Message)" }
            if ($zipEntries.Count -gt $MaxEntries) { throw "'$Path' has $($zipEntries.Count) entries, more than the limit of $MaxEntries." }
            foreach ($entry in $zipEntries) {
                if (-not (Test-ITArchiveEntryName -Name $entry.FullName)) { $unsafe.Add($entry.FullName); continue }
                $name = $entry.FullName.Replace('\', '/')
                if ($name.EndsWith('/', [System.StringComparison]::Ordinal)) { $folders.Add($name.TrimEnd('/')); continue }
                $files.Add([pscustomobject]@{ FullPath = $name; Location = $entry.FullName; Length = $entry.Length })
                $declared += $entry.Length
                if ($name.Split('/')[-1] -eq 'results.xml') {
                    $manifestsFound.Add($name)
                    if ($entry.Length -gt $maxManifestBytes) { $problems.Add("'$name' was not read: it is larger than $($maxManifestBytes / 1MB) MB."); continue }
                    try {
                        $reader = New-Object System.IO.StreamReader($entry.Open())
                        try { $manifests[$name] = $reader.ReadToEnd() } finally { $reader.Dispose() }
                    }
                    catch { $problems.Add("'$name' could not be read: $($_.Exception.GetBaseException().Message)") }
                }
            }
        }
        finally { $zip.Dispose() }
    }

    # The manifest closest to the top is the package's own.
    $manifestPath = $manifestsFound | Sort-Object { $_.Split('/').Count }, { $_ } | Select-Object -First 1
    $prefix = ''
    if ($manifestPath) { $prefix = $manifestPath.Substring(0, $manifestPath.Length - 'results.xml'.Length) }

    $items = [ordered]@{}
    $packageFiles = New-Object 'System.Collections.Generic.List[object]'
    $addItem = {
        param($FullPath, $File)
        if (-not $FullPath.StartsWith($prefix, [System.StringComparison]::Ordinal)) { return }
        $relative = $FullPath.Substring($prefix.Length)
        $top = $relative.Split('/')[0]
        if (-not $top -or $relative -eq 'results.xml') { return }
        if (-not $items.Contains($top)) {
            $items[$top] = [pscustomobject]@{ Name = $top; FileCount = 0; SizeBytes = [long]0; Files = (New-Object 'System.Collections.Generic.List[object]') }
        }
        if ($null -ne $File) {
            $packageFile = [pscustomobject]@{ Path = $relative; Item = $top; Location = $File.Location; Length = [long]$File.Length }
            $items[$top].FileCount++
            $items[$top].SizeBytes += $File.Length
            $items[$top].Files.Add($packageFile)
            $packageFiles.Add($packageFile)
        }
    }
    foreach ($folder in $folders) { & $addItem $folder $null }
    foreach ($file in $files) { & $addItem $file.FullPath $file }

    [pscustomobject]@{
        SourceType      = $sourceType
        Path            = $Path
        Prefix          = $prefix
        Manifest        = $(if ($manifestPath) { $manifests[$manifestPath] })
        Items           = @($items.Values)
        Files           = $packageFiles.ToArray()
        DeclaredBytes   = $declared
        UnsafeEntries   = $unsafe.ToArray()
        Problems        = $problems.ToArray()
    }
}
