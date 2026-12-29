function Get-ITMacCollection {
    <#
    .SYNOPSIS
        Tells whether a listed package is one the macOS collector made, and returns its record and where its files are;
        nothing for any other package.
    .DESCRIPTION
        The macOS collector writes collection.json at the top of its package, with "platform": "macOS". A package
        Intune collected from Windows has results.xml and no such file, and a Windows package collected on the device
        keeps its record in a folder of its own, so the two are never mixed up. The collection.json closest to the top
        is taken (a ZIP made from a folder has that folder in front of every path), and its folder is the package's
        root.

        A record that names another platform is refused with the reason, so a package from a platform this module does
        not read is never analysed as if it were one it reads. A file that is not JSON, or JSON that names no platform, is
        not the collector's record: the package is then not a Mac's and nothing is returned.
    .OUTPUTS
        An object with Record (IntuneTroubleshooter.MacCollection), Prefix (the folder in front of the package's paths,
        or empty) and Files (the package's files by their path below Prefix), or nothing.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseLiteralInitializerForHashtable', '', Justification = 'Paths in a package are compared exactly, with an explicit comparer.')]
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Listing)
    # With results.xml the package is from Windows, whatever else it holds.
    if ($Listing.Manifest -or $Listing.Prefix) { return }
    $recordFile = $null
    $depth = [int]::MaxValue
    foreach ($file in $Listing.Files) {
        $parts = $file.Path.Split('/')
        if ($parts[-1] -cne 'collection.json' -or $parts.Count -ge $depth -or $parts.Count -gt 2) { continue }
        $recordFile = $file
        $depth = $parts.Count
    }
    if ($null -eq $recordFile) { return }
    $text = $null
    try { $text = Read-ITPackageText -Listing $Listing -File $recordFile -MaxBytes 4MB }
    catch {
        # Not the end of the package: a Windows package can hold a file of this name. The reason joins the listing's
        # problems, which become limitations of the session (Get-ITPackageArtifact), so it is never lost.
        $reason = "'$($recordFile.Path)' could not be read, so the package is not taken for a Mac's: $(Format-ITFoundValue $_.Exception.GetBaseException().Message 300)"
        Write-Verbose $reason
        if ($null -ne $Listing.PSObject.Properties['Problems']) { $Listing.Problems = [string[]]@(@($Listing.Problems | Where-Object { $_ }) + $reason) }
        return
    }
    $record = Read-ITMacCollectionRecord -Text $text -SourceName $recordFile.Path
    if (-not $record.Platform) { return }
    if ($record.Platform -cne 'macOS') { throw "'$($Listing.Path)' was collected on the platform '$(Format-ITFoundValue $record.Platform 40)', which this version of the module does not read (Windows and macOS)." }

    $prefix = $recordFile.Path.Substring(0, $recordFile.Path.Length - 'collection.json'.Length)
    $files = New-Object System.Collections.Hashtable ([System.StringComparer]::Ordinal)
    foreach ($file in $Listing.Files) {
        if (-not $file.Path.StartsWith($prefix, [System.StringComparison]::Ordinal)) { continue }
        $files[$file.Path.Substring($prefix.Length)] = $file
    }
    [pscustomobject]@{ Record = $record; Prefix = $prefix; Files = $files }
}

function New-ITMacSession {
    <#
    .SYNOPSIS
        The session of a package the macOS collector made: the same object New-ITSession returns for a Windows package,
        with Platform 'macOS', the collector's record (MacCollection) and the package's files by path (MacFiles).
    .DESCRIPTION
        A Mac package has no results.xml, no cabinet and no registry export, so nothing is registered as a source: its
        files are read by path with Read-ITMacText, each when a fact needs it. Artifacts is empty and LocalCollection is
        not set, because those describe a Windows package.

        The time zone is the one the record names (an IANA name such as 'Europe/Dublin'), and the session keeps that name whatever
        this computer calls the zone (Get-ITTimeZone). For a name it has no zone for, the times are shown in UTC, with a
        limitation that says why.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Creates an in-memory session only.')]
    [CmdletBinding()]
    param([Parameter(Mandatory)][string] $Path, [Parameter(Mandatory)] $Listing, [Parameter(Mandatory)] $Mac, [switch] $NoParallel)
    $record = $Mac.Record
    $limitations = New-Object 'System.Collections.Generic.List[string]'
    foreach ($problem in (Get-ITPropertyValue $Listing 'Problems')) { if ($problem) { $limitations.Add($problem) } }
    if ($Listing.UnsafeEntries.Count) { $limitations.Add("$($Listing.UnsafeEntries.Count) entry(ies) of the ZIP have a name that is not safe to read, and were left out.") }
    $limitations.Add('This package is from a Mac. Reading Mac packages is new in this module: of the apps and scripts only what the log of the Microsoft Intune agent holds.')
    if ($record.Draft -eq $true) { $limitations.Add("The package was made by a draft of the macOS collector$(if ($record.CollectorVersion) { " ($($record.CollectorVersion))" }), so what it holds can change between collector versions.") }
    if ($record.Error) { $limitations.Add($record.Error) }
    foreach ($note in $record.Unrecognised) { $limitations.Add("$($Mac.Prefix)collection.json: $note") }

    $collectedAt = Get-ITCollectionTime -Path $Path
    if ($null -eq $collectedAt -and $record.StartedUtc -is [datetime]) {
        $start = $record.StartedUtc
        $collectedAt = [datetime]::SpecifyKind($start.AddTicks(-($start.Ticks % [timespan]::TicksPerSecond)), [System.DateTimeKind]::Utc)
    }
    $zone = [pscustomobject]@{ Id = $null; Source = $null; Info = $null }
    if ($record.TimeZoneId) {
        $why = $null
        $info = Get-ITTimeZone -Id $record.TimeZoneId -Reason ([ref] $why)
        if ($null -ne $info) { $zone = [pscustomobject]@{ Id = $record.TimeZoneId.Trim(); Source = "$($Mac.Prefix)collection.json"; Info = $info } }
        else { $limitations.Add("The Mac's time zone '$(Format-ITFoundValue $record.TimeZoneId)' from $($Mac.Prefix)collection.json is not known on this computer, so times are shown in UTC only: $why") }
    }
    else { $limitations.Add("The Mac's time zone is not in $($Mac.Prefix)collection.json, so times are shown in UTC only.") }

    $session = [pscustomobject]@{
        PSTypeName      = 'IntuneTroubleshooter.Session'
        SessionId       = [guid]::NewGuid().ToString()
        Path            = $Path
        SourceType      = $Listing.SourceType
        Kept            = $true
        CollectedAtUtc  = $collectedAt
        ManifestFound   = $false
        Artifacts       = @()
        LocalCollection = $null
        Listing         = $Listing
        TimeZone        = $zone
        Limitations     = $limitations
        Nested          = New-Object 'System.Collections.Generic.List[object]'
        Sources         = [System.Collections.Generic.Dictionary[string, object]]::new([System.StringComparer]::OrdinalIgnoreCase)
        Cache           = [System.Collections.Generic.Dictionary[string, object]]::new([System.StringComparer]::OrdinalIgnoreCase)
        Parallel        = -not $NoParallel
        Archive         = $null
        Temp            = $null
        ExtractedBytes  = [long]0
        Closed          = $false
        # What only a Mac session has. A session without Platform is from Windows (Test-ITMacSession).
        Platform        = 'macOS'
        MacCollection   = $record
        MacPrefix       = $Mac.Prefix
        MacFiles        = $Mac.Files
    }
    # As New-ITSession: the archive must not stay open when opening fails or is stopped.
    $opened = $false
    try {
        if ($Listing.SourceType -eq 'Zip') { $session.Archive = Open-ITZipArchive -Path $Path -MaxEntries $script:ITSettings.MaxArchiveEntries -MaxBytes $script:ITSettings.MaxArchiveBytes }
        $opened = $true
    }
    finally { if (-not $opened) { Close-ITSession -Session $session } }
    Write-Verbose "Opened '$Path' as a Mac package with $($Mac.Files.Count) file(s)."
    $session
}

function Test-ITMacSession {
    <#
    .SYNOPSIS
        Whether a session is of a package from a Mac. A session made by code that knew Windows only has no Platform.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([AllowNull()] $Session)
    $null -ne $Session -and $null -ne $Session.PSObject.Properties['Platform'] -and $Session.Platform -ceq 'macOS'
}

function Read-ITMacText {
    <#
    .SYNOPSIS
        Reads one text file of a Mac package by its path in the package, such as 'commands/sw_vers.txt', with what the
        collector's record says about the item that wrote it.
    .DESCRIPTION
        Never throws. Found says the file is in the package; Text holds it; Error says why it could not be read. When
        the file is not there, Reason says why in the collector's own words, when its record has an item for the file
        that was not collected (Outcome and the item's reason), so a fact can say "the Mac had none" apart from "the
        collector could not read it". Read once per session and kept, as several facts read the same file.
    .PARAMETER Request
        The item's request in the record, for a file that was not written: an item that was not collected names no
        file, so it is found by its request.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Session, [Parameter(Mandatory)][string] $Path, [string] $Request, [long] $MaxBytes = 8MB)
    $key = "MacText:$Path"
    $cached = $null
    if ($Session.Cache.TryGetValue($key, [ref] $cached)) { return $cached }
    $display = "$($Session.MacPrefix)$Path"
    $result = [pscustomobject]@{ Found = $false; Path = $display; Text = $null; Outcome = $null; Reason = $null; Error = $null }
    foreach ($item in @($Session.MacCollection.Items)) {
        if (($item.File -is [string] -and $item.File -ceq $Path) -or ($Request -and $item.Request -ceq $Request)) { $result.Outcome = $item.Outcome; $result.Reason = $item.Reason; break }
    }
    $file = $Session.MacFiles[$Path]
    if ($null -eq $file) {
        if (-not $result.Reason) { $result.Reason = "The package has no $display." }
        elseif ($result.Outcome -and $result.Outcome -cne 'Collected') { $result.Reason = "The collector did not write $display ($($result.Outcome)): $($result.Reason)" }
    }
    else {
        $result.Found = $true
        try { $result.Text = [string](Read-ITPackageText -Listing $Session.Listing -File $file -MaxBytes $MaxBytes) }
        catch { $result.Error = Format-ITFoundValue $_.Exception.GetBaseException().Message 300 }
    }
    $Session.Cache[$key] = $result
    $result
}

function Read-ITMacJson {
    <#
    .SYNOPSIS
        Reads one JSON file of a Mac package (Read-ITMacText), parsed. Data is empty, with Error, when it is not JSON.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Session, [Parameter(Mandatory)][string] $Path, [string] $Request)
    $read = Read-ITMacText -Session $Session -Path $Path -Request $Request
    $result = [pscustomobject]@{ Found = $read.Found; Path = $read.Path; Data = $null; Outcome = $read.Outcome; Reason = $read.Reason; Error = $read.Error }
    if ($read.Found -and $null -eq $read.Error) {
        try { $result.Data = ConvertFrom-ITJson -Text $read.Text }
        catch { $result.Error = "It is not JSON this module reads: $(Format-ITFoundValue $_.Exception.GetBaseException().Message 300)" }
    }
    $result
}
