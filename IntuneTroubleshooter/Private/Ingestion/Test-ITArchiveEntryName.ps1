function Test-ITArchiveEntryName {
    <#
    .SYNOPSIS
        Tests whether a name inside an archive is safe to use as a relative path on Windows.
    .DESCRIPTION
        Refuses absolute paths, drive letters and colons (which also name alternate data streams), '.' and '..'
        segments, characters Windows does not allow in file names, control characters, names ending in a dot or space
        (Windows trims these, so two names could reach one file), and reserved device names such as CON or LPT1.
        Both '/' and '\' separate folders.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([Parameter(Mandatory)][AllowEmptyString()][string] $Name)

    if ([string]::IsNullOrEmpty($Name) -or $Name.Length -gt 1024) { return $false }
    if ($Name[0] -eq [char]'/' -or $Name[0] -eq [char]'\' -or $Name.IndexOf([char]':') -ge 0) { return $false }
    $invalid = [System.IO.Path]::GetInvalidFileNameChars()
    $segments = $Name.Replace('\', '/').TrimEnd('/').Split('/')
    foreach ($segment in $segments) {
        if ($segment.Length -eq 0 -or $segment -eq '.' -or $segment -eq '..') { return $false }
        if ($segment.IndexOfAny($invalid) -ge 0) { return $false }
        if ($segment[-1] -eq [char]'.' -or $segment[-1] -eq [char]' ') { return $false }
        foreach ($character in $segment.ToCharArray()) { if ([int]$character -lt 32) { return $false } }
        $base = $segment.Split('.')[0].Trim().ToUpperInvariant()
        if ($base -match '^(CON|PRN|AUX|NUL|COM[0-9\u00B9\u00B2\u00B3]|LPT[0-9\u00B9\u00B2\u00B3])$') { return $false }
    }
    $true
}
