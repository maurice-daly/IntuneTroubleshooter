function New-ITSession {
    <#
    .SYNOPSIS
        Opens a diagnostic package for analysis: one session per analysis, which parses each source once and caches it.
    .DESCRIPTION
        Validates and lists the package (ZIP or folder), identifies its items, opens nested packages (the MDM
        diagnostics cab and any Autopilot collector supplement), registers every source the module can read, and works
        out the device's time zone. Sources are parsed only when first asked for, through Get-ITSourceData or
        Import-ITSource.

        Files are extracted only when a source needs them, into a private temporary folder that Close-ITSession
        removes. The package itself is only read. Always close the session, or use Use-ITSession, which does. When
        opening fails or is stopped (Ctrl+C), the archives it opened and the temporary folder are removed before it
        returns.
    .PARAMETER NoParallel
        Parse one file at a time even on PowerShell 7.
    .OUTPUTS
        IntuneTroubleshooter.Session
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Creates an in-memory session; files go only to its own private temporary folder.')]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string] $Path,
        [switch] $NoParallel
    )

    $resolved = (Get-Item -LiteralPath $Path -Force -ErrorAction Stop).FullName
    $settings = $script:ITSettings
    $listing = Get-ITPackageListing -Path $resolved -MaxEntries $settings.MaxArchiveEntries
    if ($listing.SourceType -eq 'Zip' -and $listing.DeclaredBytes -gt $settings.MaxArchiveBytes) {
        throw "'$resolved' would expand to $($listing.DeclaredBytes) bytes, more than the limit of $($settings.MaxArchiveBytes)."
    }
    # A package the macOS collector made says so in the record at its top (Get-ITMacCollection). It has no results.xml
    # and none of the Windows items, so it gets a session of its own kind, with Platform 'macOS'.
    $mac = Get-ITMacCollection -Listing $listing
    if ($null -ne $mac) { return New-ITMacSession -Path $resolved -Listing $listing -Mac $mac -NoParallel:$NoParallel }
    $discovery = Get-ITPackageArtifact -Listing $listing
    if ($discovery.Artifacts.Count -eq 0) {
        # What could not be listed or read may be why nothing was recognised, so it is said with the refusal.
        $unread = @($listing.Problems | Where-Object { $_ })
        throw "'$resolved' does not look like an Intune diagnostic package.$(if ($unread.Count) { " Not all of it could be read: $(Format-ITFoundValue (@($unread | Select-Object -First 3) -join ' ') 600)" })"
    }

    $limitations = New-Object 'System.Collections.Generic.List[string]'
    foreach ($text in $discovery.Limitations) { $limitations.Add($text) }
    # A package collected on the device (New-IntuneDiagnosticPackage) says so in its record. It is read here, isolated:
    # a record that cannot be read is a limitation, and the package is still never treated as one from Intune.
    $localCollection = $null
    if ($null -ne $discovery.LocalRecord) {
        try {
            $localCollection = Get-ITLocalCollection -Listing $listing -Item $discovery.LocalRecord
            $limitations.Add("This package was not collected by Intune as SYSTEM but by IntuneTroubleshooter on the device: $($localCollection.CollectedBy). What that account could not read is missing, and some results differ from what SYSTEM would see.")
            if ($localCollection.Error) { $limitations.Add($localCollection.Error) }
            foreach ($note in $localCollection.Unrecognised) { $limitations.Add("$($script:ITLocalRecordFolder)/collection.json: $note") }
        }
        catch {
            $limitations.Add("This package says it was collected on the device, but $($script:ITLocalRecordFolder)/collection.json could not be read: $(Format-ITFoundValue $_.Exception.GetBaseException().Message 300)")
        }
    }

    # The time in the package's name. A package collected on the device also has the start of its collection in its
    # record, which is used when the name has no time: the private folder a local run is analysed in, or a renamed one.
    $collectedAt = Get-ITCollectionTime -Path $resolved
    if ($null -eq $collectedAt -and $null -ne $localCollection -and $localCollection.StartedUtc -is [datetime]) {
        $start = $localCollection.StartedUtc
        $collectedAt = [datetime]::SpecifyKind($start.AddTicks(-($start.Ticks % [timespan]::TicksPerSecond)), [System.DateTimeKind]::Utc)
    }
    # New-IntuneDiagnosticPackage has its package analysed in its private temporary folder when it keeps none.
    $inTemp = $null -ne $localCollection -and [System.IO.Path]::GetFileName([System.IO.Path]::GetDirectoryName($resolved)) -match '^IntuneTroubleshooter-[0-9a-f]{32}$'

    $session = [pscustomobject]@{
        PSTypeName     = 'IntuneTroubleshooter.Session'
        SessionId      = [guid]::NewGuid().ToString()
        Path           = $resolved
        SourceType     = $listing.SourceType
        # False for a package that is deleted after this analysis; its path then means nothing to the reader.
        Kept           = -not $inTemp
        CollectedAtUtc = $collectedAt
        ManifestFound  = $discovery.ManifestFound
        Artifacts      = $discovery.Artifacts
        # The record of a package collected on the device (IntuneTroubleshooter.LocalCollection), or $null for one from
        # Intune.
        LocalCollection = $localCollection
        Listing        = $listing
        TimeZone       = $null
        Limitations    = $limitations
        Nested         = New-Object 'System.Collections.Generic.List[object]'
        Sources        = [System.Collections.Generic.Dictionary[string, object]]::new([System.StringComparer]::OrdinalIgnoreCase)
        Cache          = [System.Collections.Generic.Dictionary[string, object]]::new([System.StringComparer]::OrdinalIgnoreCase)
        Parallel       = -not $NoParallel
        Archive        = $null
        Temp           = $null
        ExtractedBytes = [long]0
        Closed         = $false
    }

    # A finally block, not a catch block: catch does not run when the pipeline is stopped (Ctrl+C), and the archives and
    # the temporary folder, with what was extracted into it, must not outlive a stop either.
    $opened = $false
    try {
        if ($listing.SourceType -eq 'Zip') {
            $session.Archive = Open-ITZipArchive -Path $resolved -MaxEntries $settings.MaxArchiveEntries -MaxBytes $settings.MaxArchiveBytes
        }
        Register-ITSessionSource -Session $session
        $session.TimeZone = Resolve-ITDeviceTimeZone -Session $session
        $opened = $true
    }
    finally {
        if (-not $opened) { Close-ITSession -Session $session }
    }
    Write-Verbose "Opened '$resolved' with $($session.Sources.Count) source(s)."
    $session
}

function Close-ITSession {
    <#
    .SYNOPSIS
        Ends a session: closes open archives and deletes the temporary folder with everything extracted into it.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Session)
    if ($Session.Closed) { return }
    $Session.Closed = $true
    foreach ($nested in $Session.Nested) {
        if ($null -ne $nested.Archive) { $nested.Archive.Dispose(); $nested.Archive = $null }
    }
    if ($null -ne $Session.Archive) { $Session.Archive.Dispose(); $Session.Archive = $null }
    $Session.Cache.Clear()
    if ($null -ne $Session.Temp) { Remove-ITTempFolder -TempFolder $Session.Temp }
    Write-Verbose "Closed session for '$($Session.Path)'."
}

function Use-ITSession {
    <#
    .SYNOPSIS
        Opens a session, runs a script block with it, and closes it afterwards, also after an error or Ctrl+C.
    .EXAMPLE
        Use-ITSession -Path $package -ScriptBlock { param($Session) Get-ITSourceData -Session $Session -Name 'IME:AppWorkload' }
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string] $Path,
        [Parameter(Mandatory)][scriptblock] $ScriptBlock,
        [switch] $NoParallel
    )
    $session = $null
    try {
        # Inside the try, so a stop just after the session has opened still closes it. New-ITSession cleans up after
        # itself when it fails or is stopped while opening.
        $session = New-ITSession -Path $Path -NoParallel:$NoParallel
        & $ScriptBlock $session
    }
    finally { if ($null -ne $session) { Close-ITSession -Session $session } }
}

function Get-ITSessionTemp {
    <#
    .SYNOPSIS
        The session's private temporary folder, created on first use.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Session)
    if ($Session.Closed) { throw 'The session is closed.' }
    if ($null -eq $Session.Temp) { $Session.Temp = New-ITTempFolder -Root $script:ITSettings['TempRoot'] }
    $Session.Temp
}
