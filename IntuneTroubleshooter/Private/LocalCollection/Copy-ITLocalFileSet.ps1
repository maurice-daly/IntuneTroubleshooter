function Copy-ITLocalFileSet {
    <#
    .SYNOPSIS
        Copies the files one FoldersFiles item asks for into a new folder, as Intune's collection does.
    .DESCRIPTION
        Pattern is a full path whose last part may hold wildcards ('...\Logs\*.*'). Only the files directly in that
        folder are taken, not subfolders (the DiagnosticLog CSP does not recurse), and each is written under its name in
        lower case, as in Intune's packages. Every rolled generation of a log that is still on disk matches the pattern,
        so all of them are copied.

        Files are opened for reading with sharing, so a log another program is writing is still copied. A link (a reparse
        point: symbolic link, junction, mount point) is not followed, so a link planted in a folder that others can write
        to cannot pull another file into the package:
        - Root is the known folder the pattern starts in (Windows, ProgramData, ProgramFiles, SystemTemp, OwnTemp). The
          pattern's folder must be Root or under it. Root and every existing folder below it down to the pattern's folder
          are checked before the files are listed; when one is a link, nothing is copied and the item fails with
          ERROR_CANT_ACCESS_FILE (0x80070780), naming that folder. They are checked again after each file is opened, and
          a file is not copied when one has become a link. The folders above Root are not checked: other accounts cannot
          change them (the Windows, ProgramData and Program Files folders are protected by Windows, and the run's own
          temporary folder is in this account's profile), and an administrator may have made one a link on purpose.
          A folder swapped for a link and back again between two of these checks is not detected.
        - A file that is a link, before or after it is opened, is left out and reported.
        Each file is copied in chunks against a deadline and a size budget; a file that cannot be read is left out and
        reported, and the others are still copied. Nothing is written outside Destination, and a file already there is
        never overwritten.
    .PARAMETER Root
        The known folder Pattern starts in, as the list's placeholder gives it.
    .OUTPUTS
        An object with Copied, Bytes, Found, HResult (of the first failure, or for nothing found: 0x80070003 when the
        folder does not exist, 0x80070002 when no file matches; 0x80070780 for a link not followed, 0x80070057 for a
        folder outside Root) and Problems (text, at most 20, with a note when there were more).
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Writes only into the run''s private folder; New-IntuneDiagnosticPackage asks ShouldProcess.')]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string] $Pattern,
        [Parameter(Mandatory)][string] $Destination,
        [Parameter(Mandatory)][string] $Root,
        [ValidateRange(1, 86400)][int] $TimeoutSeconds = 600,
        [long] $MaxBytes = 8GB
    )
    $result = [pscustomobject]@{ Copied = 0; Bytes = [long]0; Found = 0; HResult = $null; Problems = $null }
    $problems = New-Object 'System.Collections.Generic.List[string]'
    $note = {
        param([string] $Text, $HResult)
        if ($null -eq $result.HResult -and $null -ne $HResult) { $result.HResult = [int]$HResult }
        if ($problems.Count -lt 20) { $problems.Add($Text) } elseif ($problems.Count -eq 20) { $problems.Add('more problems were not listed') }
    }
    $folder = [System.IO.Path]::GetDirectoryName($Pattern)
    $leaf = [System.IO.Path]::GetFileName($Pattern)
    $reparse = [System.IO.FileAttributes]::ReparsePoint
    $cantAccess = -2147022976   # ERROR_CANT_ACCESS_FILE (0x80070780), for a link that is not followed
    $watch = [System.Diagnostics.Stopwatch]::StartNew()

    # $chain: Root, then each folder below it down to the pattern's folder.
    $invalid = -2147024809   # E_INVALIDARG (0x80070057)
    try {
        $rootFull = [System.IO.Path]::GetFullPath($Root).TrimEnd('\')
        $folderFull = [System.IO.Path]::GetFullPath($folder).TrimEnd('\')
    }
    catch { $result.HResult = $invalid; $result.Problems = "The path could not be read: $($_.Exception.GetBaseException().Message)"; return $result }
    if (-not ($folderFull -eq $rootFull -or $folderFull.StartsWith($rootFull + '\', [System.StringComparison]::OrdinalIgnoreCase))) {
        $result.HResult = $invalid
        $result.Problems = "The folder is not in '$Root', the known folder the item starts in, so it was not read."
        return $result
    }
    $current = $rootFull
    $chain = @($rootFull; foreach ($part in $folderFull.Substring($rootFull.Length).Split([char[]]@('\'), [System.StringSplitOptions]::RemoveEmptyEntries)) { $current = "$current\$part"; $current })

    try { $link = Find-ITLinkedFolder -Path $chain }
    catch {
        $base = $_.Exception.GetBaseException()
        $result.HResult = $(if ($base -is [System.UnauthorizedAccessException]) { -2147024891 } elseif ($base.HResult -lt 0) { $base.HResult } else { -2147467259 })
        $result.Problems = "The folders of the path could not be checked for links: $($base.Message)"
        return $result
    }
    if ($link) {
        $result.HResult = $cantAccess
        $result.Problems = $(if ($link -eq $folderFull) { 'The folder is a link (reparse point), so it was not followed.' } else { "'$link', a folder on the way, is a link (reparse point), so it was not followed." })
        return $result
    }
    if (-not [System.IO.Directory]::Exists($folder)) { $result.HResult = -2147024893; $result.Problems = 'The folder does not exist.'; return $result }
    try {
        $files = @([System.IO.Directory]::GetFiles($folder, $leaf))
    }
    catch {
        $base = $_.Exception.GetBaseException()
        $result.HResult = $(if ($base -is [System.UnauthorizedAccessException]) { -2147024891 } else { $base.HResult })
        $result.Problems = "The folder could not be listed: $($base.Message)"
        return $result
    }
    $result.Found = $files.Count
    if ($files.Count -eq 0) { $result.HResult = -2147024894; $result.Problems = 'No file matches.'; return $result }

    $null = New-Item -ItemType Directory -Path $Destination -ErrorAction Stop
    $buffer = New-Object byte[] 1048576
    $deadlineMs = [long]$TimeoutSeconds * 1000
    foreach ($file in ($files | Sort-Object)) {
        $name = [System.IO.Path]::GetFileName($file)
        if ($watch.ElapsedMilliseconds -ge $deadlineMs) { & $note "The time limit ($TimeoutSeconds s) ran out before '$name' and later files were copied." -2147023436; break }
        $target = Join-Path $Destination $name.ToLowerInvariant()
        $source = $null
        $copy = $null
        try {
            if (([System.IO.File]::GetAttributes($file) -band $reparse) -eq $reparse) { & $note "'$name' is a link (reparse point), so it was not followed." $cantAccess; continue }
            $source = New-Object System.IO.FileStream($file, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, ([System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete), 4096, [System.IO.FileOptions]::SequentialScan)
            # Checked again once open: a file, or a folder on its path, swapped for a link before it was opened is not
            # copied.
            if (([System.IO.File]::GetAttributes($file) -band $reparse) -eq $reparse) { & $note "'$name' became a link (reparse point) while it was opened, so it was not copied." $cantAccess; continue }
            $moved = Find-ITLinkedFolder -Path $chain
            if ($moved) { & $note "'$name' was not copied: '$moved', a folder on its path, became a link (reparse point) while it was opened." $cantAccess; continue }
            if ($result.Bytes + $source.Length -gt $MaxBytes) { & $note "'$name' was not copied: it would take the item past $([Math]::Round($MaxBytes / 1GB, 1)) GB." -2147024673; continue }
            $copy = New-Object System.IO.FileStream($target, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
            $written = [long]0
            while (($read = $source.Read($buffer, 0, $buffer.Length)) -gt 0) {
                $copy.Write($buffer, 0, $read)
                $written += $read
                if ($result.Bytes + $written -gt $MaxBytes) { throw "it grew past the size limit while it was copied" }
                if ($watch.ElapsedMilliseconds -ge $deadlineMs) { throw "the time limit ($TimeoutSeconds s) ran out while it was copied" }
            }
            $copy.Dispose()
            $copy = $null
            $result.Copied++
            $result.Bytes += $written
        }
        catch {
            $base = $_.Exception.GetBaseException()
            $hresult = $(if ($base -is [System.UnauthorizedAccessException]) { -2147024891 } elseif ($base.HResult -ne 0) { $base.HResult } else { -2147467259 })
            & $note "'$name' could not be copied: $($base.Message)" $hresult
            if ($null -ne $copy) {
                $copy.Dispose()
                $copy = $null
                try { Remove-Item -LiteralPath $target -Force -ErrorAction Stop }
                catch { & $note "The part of '$name' already copied could not be removed, so the package holds it cut short: $($_.Exception.Message)" $null }
            }
        }
        finally {
            if ($null -ne $source) { $source.Dispose() }
            if ($null -ne $copy) { $copy.Dispose() }
        }
    }
    if ($problems.Count) { $result.Problems = $problems -join ' ' }
    $result
}

function Find-ITLinkedFolder {
    <#
    .SYNOPSIS
        The first of the folders given, in order from the top, that is a link (reparse point: symbolic link, junction,
        mount point), or nothing.
    .DESCRIPTION
        A folder that does not exist ends the search, because none below it can exist. Any other failure to read a
        folder's attributes (access denied, for example) is an error, which the caller reports: such a folder is never
        taken for one that is not a link.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][string[]] $Path)
    foreach ($folder in $Path) {
        try { $attributes = [System.IO.File]::GetAttributes($folder) }
        catch [System.IO.FileNotFoundException], [System.IO.DirectoryNotFoundException] { return }
        if (($attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { return $folder }
    }
}
