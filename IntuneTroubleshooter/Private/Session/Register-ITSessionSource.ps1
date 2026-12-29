function Get-ITSourceKey {
    <#
    .SYNOPSIS
        The lookup key for a source name. Event log and registry export names are compared without case, and with any run
        of separators (space, /, \, _, -) as one hyphen, because packages write them differently
        ('Microsoft-Windows-AAD/Operational' in results.xml, 'microsoft-windows-aad%4operational.evtx' in the event log
        folder, 'microsoft-windows-aad-operational.evtx' in the MDM cab). Separators are not removed: channels such as
        'Microsoft-Windows-AppXDeployment-Server/Operational' and 'Microsoft-Windows-AppXDeploymentServer/Operational'
        are different logs.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][string] $Name)
    $colon = $Name.IndexOf([char]':')
    if ($colon -lt 0) { return $Name.ToLowerInvariant() }
    $kind = $Name.Substring(0, $colon).ToLowerInvariant()
    $rest = $Name.Substring($colon + 1).Trim().Trim('"')
    if ($kind -eq 'eventlog' -or ($kind -eq 'registry' -and $rest -ne 'MdmDump')) {
        $rest = [regex]::Replace($rest.ToLowerInvariant().Replace('%4', '/'), '[\s/\\_\-]+', '-').Trim([char]'-')
    }
    else { $rest = $rest.ToLowerInvariant() }
    "$kind`:$rest"
}

function New-ITSourceRecord {
    <#
    .SYNOPSIS
        A source's definition and status: what it is, where it is read from, and, once parsed, what was found.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Creates an in-memory object only.')]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string] $Name,
        [Parameter(Mandatory)][string] $Kind,
        [Parameter(Mandatory)][string] $Parser,
        [string] $Category
    )
    [pscustomobject]@{
        PSTypeName    = 'IntuneTroubleshooter.SourceStatus'
        Name          = $Name
        Key           = Get-ITSourceKey -Name $Name
        Kind          = $Kind
        Parser        = $Parser
        Category      = $Category
        Present       = $false
        Parsed        = $false
        Files         = New-Object 'System.Collections.Generic.List[string]'
        Alternates    = New-Object 'System.Collections.Generic.List[string]'
        SkippedCopies = New-Object 'System.Collections.Generic.List[string]'
        Records       = $null
        Malformed     = 0
        Duplicates    = 0
        FirstUtc      = $null
        LastUtc       = $null
        FirstLocal    = $null
        LastLocal     = $null
        TimeBasis     = $null
        Errors        = New-Object 'System.Collections.Generic.List[string]'
        # What was read but not as expected: unrecognised values, missing fields, fallbacks. Kept apart from Errors,
        # which say what could not be read at all.
        Warnings      = New-Object 'System.Collections.Generic.List[string]'
        Plan          = New-Object 'System.Collections.Generic.List[object]'
    }
}

function Add-ITSourceWarning {
    <#
    .SYNOPSIS
        Adds a warning to a source once: a source read again (an event log for other event IDs) reports it once.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Source, [Parameter(Mandatory)][string] $Text)
    if (-not $Source.Warnings.Contains($Text)) { $Source.Warnings.Add($Text) }
}

function New-ITFileReference {
    <#
    .SYNOPSIS
        A file a source can be read from: in the package, in a cab, or in a supplement ZIP.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Creates an in-memory object only.')]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][ValidateSet('Package', 'Cab', 'Supplement')][string] $Origin,
        [Parameter(Mandatory)][string] $Entry,
        [Parameter(Mandatory)][string] $DisplayPath,
        [long] $Length,
        $Container,
        $CabEntry,
        [int] $Rank = 0
    )
    [pscustomobject]@{
        Origin      = $Origin
        Entry       = $Entry
        DisplayPath = $DisplayPath
        Length      = $Length
        Container   = $Container
        CabEntry    = $CabEntry
        Rank        = $Rank
        LocalPath   = $null
    }
}

function Add-ITSessionSource {
    <#
    .SYNOPSIS
        Adds a source record to a session, or returns the record already there under the same key.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Session, [Parameter(Mandatory)] $Record)
    $existing = $null
    if ($Session.Sources.TryGetValue($Record.Key, [ref] $existing)) { return $existing }
    $Session.Sources[$Record.Key] = $Record
    $Record
}

function Add-ITSourceFile {
    <#
    .SYNOPSIS
        Adds a file to the list a source will read.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Source, [Parameter(Mandatory)] $File)
    $Source.Plan.Add($File)
    $Source.Files.Add($File.DisplayPath)
    $Source.Present = $true
}

function Get-ITLogFileOrder {
    <#
    .SYNOPSIS
        Sorts rolled-over log files before the current one: '<name>-yyyyMMdd-HHmmss.log' by its stamp, collector copies
        '<name>-rolled-yyyyMMddTHHmmssZ.log' by theirs, and '<name>.log' last.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][string] $Leaf)
    $match = [regex]::Match($Leaf, '-(?<date>\d{8})-(?<time>\d{6})\.log$|-rolled-(?<date>\d{8})T(?<time>\d{6})Z\.log$', 'IgnoreCase')
    if ($match.Success) { return "$($match.Groups['date'].Value)$($match.Groups['time'].Value)|$($Leaf.ToLowerInvariant())" }
    "99999999999999|$($Leaf.ToLowerInvariant())"
}

function Get-ITSessionSupplement {
    <#
    .SYNOPSIS
        The Autopilot collector supplements a session reads, earliest collection first.
    .DESCRIPTION
        Supplements that opened without a problem and that the final ZIP of the same collection does not replace (see
        Register-ITSessionSource), ordered by the startedUtc of their collection, then by path (ordinal). With
        -Replaced, the ones that are replaced instead.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Session, [switch] $Replaced)
    $found = @(foreach ($nested in $Session.Nested) {
            if ($nested.Kind -ne 'Supplement' -or $nested.Problem -or $null -eq $nested.Manifest) { continue }
            if ([bool]$nested.SupersededBy -eq [bool]$Replaced) { $nested }
        })
    $keys = [string[]]@(foreach ($supplement in $found) {
            $started = $supplement.Manifest.StartedUtc
            '{0:D19}|{1}' -f $(if ($null -ne $started) { $started.Ticks } else { [long]::MaxValue }), $supplement.DisplayPath
        })
    [Array]::Sort([Array]$keys, [Array]$found, [System.Collections.IComparer][System.StringComparer]::Ordinal)
    $found
}

function Register-ITSessionSource {
    <#
    .SYNOPSIS
        Finds every source the module can read in a session's package and records where each is read from.
    .DESCRIPTION
        IME logs come from the package's IME logs item, then copies in the MDM cab and in collector supplements. A copy
        with the same file name and length as one already listed is the same file (logs only grow), so it is not read
        again. Other copies are read and their records de-duplicated (Merge-ITEventSet).

        Event logs come from Events items first, then the event log folder, then the MDM cab: only the first copy found
        is read and the others are listed as alternates. Copies in collector supplements are always read and merged,
        after the package's copy. A channel takes its name from the package's copy when there is one, so the source
        names and event IDs of the package's records are the same with or without a supplement.

        A collector writes one ZIP per collection, and every ZIP's collector.json has the collection's startedUtc. A
        checkpoint ZIP (completedUtc null) can stay beside the final ZIP of its collection when a reader blocked its
        replacement, and docs/COLLECTOR.md says the final ZIP is then the one to read. So of the supplements with the
        same startedUtc only one is read: a final one before a checkpoint, then the one written last (writtenUtc), then
        the first by path. The files of the others are listed as skipped copies of the sources they would have added to.

        Registry snapshots, network snapshots and connectivity checks are listed in the order they were taken:
        supplements by the start of their collection, and within one, the order of collector.json files[], which stays
        right when a time sync sets the device clock back (the file names and capturedUtc do not). Files that files[]
        does not list follow, by name.

        A package collected on the device (New-IntuneDiagnosticPackage) has its endpoint test in
        IntuneTroubleshooter-LocalCollection/connectivity/: that is the source Local:Connectivity, kept apart from
        Supplement:Connectivity because it ran as the signed-in account, not as SYSTEM. Its device details read from
        WMI, IntuneTroubleshooter-LocalCollection/device.json, are the source Local:DeviceInfo, and what Windows'
        Delivery Optimization cmdlets reported, delivery-optimization.json beside it, is Local:DeliveryOptimization. Who
        is a local administrator, administrators.json, is Local:Administrators, and how BitLocker protects each drive,
        bitlocker.json, is Local:BitLocker. The computer's certificates, certificates.json, are Local:Certificates; the
        Windows Hello for Business policy keys, hello.json, are Local:WindowsHello; and the state of the domain join and
        hybrid join, hybrid-join.json, is Local:HybridJoin, with the end of NetSetup.log beside it, netsetup.log, as
        Local:NetSetup. The updates Windows offers, windows-update.json, are Local:WindowsUpdate. Each is absent in a package from Intune, and in a local package written before it was added
        (19, 21, 23, 24 and 27 December 2026) or whose file was not written.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Session)

    $catalog = Get-ITSourceCatalog
    $artifacts = $Session.Artifacts
    $settings = $script:ITSettings
    $leafOf = { param([string] $Path) $Path.Replace('\', '/').Split('/')[-1] }

    # Nested packages: the MDM diagnostics cab, and Autopilot collector supplements.
    foreach ($record in @(Find-ITPackageArtifact -Artifacts $artifacts -Definition $catalog.items.mdmCab)) {
        foreach ($file in $record.Item.Files) {
            if ((& $leafOf $file.Path) -notmatch $catalog.nested.mdmCab.file) { continue }
            $container = [pscustomobject]@{
                Kind = 'MdmCab'; DisplayPath = $file.Path; Entries = @(); Archive = $null; Manifest = $null; Problem = $null; SupersededBy = $null
                PackageFile = (New-ITFileReference -Origin Package -Entry $file.Location -DisplayPath $file.Path -Length $file.Length)
            }
            try {
                $local = Get-ITSessionFile -Session $Session -File $container.PackageFile
                $container.Entries = @(Get-ITCabinetEntry -Path $local -MaxEntries $settings.MaxCabinetEntries -MaxBytes $settings.MaxCabinetBytes)
                $unsafe = @($container.Entries | Where-Object { -not $_.Safe }).Count
                if ($unsafe) { $Session.Limitations.Add("$unsafe file(s) in '$($file.Path)' have unsafe or duplicate names and were not read.") }
            }
            catch {
                # The innermost message: a .NET call that fails is wrapped in "Exception calling ...", which says less.
                $container.Problem = Format-ITFoundValue $_.Exception.GetBaseException().Message 300
                $Session.Limitations.Add("The MDM diagnostics cab '$($file.Path)' could not be read: $($container.Problem)")
            }
            $Session.Nested.Add($container)
        }
    }
    foreach ($file in @(Get-ITSupplementFile -Artifacts $artifacts)) {
        $container = [pscustomobject]@{
            Kind = 'Supplement'; DisplayPath = $file.Path; Entries = @(); Archive = $null; Manifest = $null; Problem = $null; SupersededBy = $null
            PackageFile = (New-ITFileReference -Origin Package -Entry $file.Location -DisplayPath $file.Path -Length $file.Length)
        }
        $Session.Nested.Add($container)
        try {
            $local = Get-ITSessionFile -Session $Session -File $container.PackageFile
            $container.Archive = Open-ITZipArchive -Path $local -MaxEntries $settings.MaxArchiveEntries -MaxBytes $settings.MaxArchiveBytes
            $entries = New-Object 'System.Collections.Generic.List[object]'
            $unsafe = 0
            foreach ($entry in $container.Archive.Entries) {
                if (-not (Test-ITArchiveEntryName -Name $entry.FullName)) { $unsafe++; continue }
                if ($entry.FullName.EndsWith('/', [System.StringComparison]::Ordinal)) { continue }
                $entries.Add([pscustomobject]@{ Name = $entry.FullName.Replace('\', '/'); Location = $entry.FullName; Length = $entry.Length })
            }
            if ($unsafe) { $Session.Limitations.Add("$unsafe entr$(if ($unsafe -eq 1) { 'y' } else { 'ies' }) in '$($file.Path)' have unsafe names and were not read.") }
            $manifestEntry = @($entries | Where-Object { $_.Name -eq 'collector.json' }) | Select-Object -First 1
            if (-not $manifestEntry) { throw 'it has no collector.json' }
            $manifestFile = New-ITFileReference -Origin Supplement -Entry $manifestEntry.Location -DisplayPath "$($file.Path)/collector.json" -Length $manifestEntry.Length -Container $container
            $container.Manifest = Read-ITCollectorManifest -Path (Get-ITSessionFile -Session $Session -File $manifestFile) -SupportedSchema $catalog.nested.supplement.schemaVersions
            if ($null -eq $container.Manifest.SchemaVersion) { throw 'its collector.json has no schemaVersion, so the layout of its files is unknown' }
            if (-not $container.Manifest.Supported) { throw "its schema version '$(Format-ITFoundValue $container.Manifest.SchemaVersion)' is not one this version of the module reads" }
            $container.Entries = $entries.ToArray()
        }
        catch {
            $container.Problem = Format-ITFoundValue $_.Exception.GetBaseException().Message 300
            $container.Entries = @()
            $Session.Limitations.Add("The Autopilot collector supplement '$($file.Path)' was not read: $($container.Problem)")
        }
    }
    # One supplement per collection (see the description): rank each, best first, and mark the others as replaced.
    $collections = @{}
    foreach ($supplement in @(Get-ITSessionSupplement -Session $Session)) {
        $manifest = $supplement.Manifest
        if ($null -eq $manifest.StartedUtc) { continue }
        $written = $(if ($null -ne $manifest.WrittenUtc) { $manifest.WrittenUtc.Ticks } else { 0 })
        $rank = '{0}|{1:D19}|{2}' -f $(if ($null -ne $manifest.CompletedUtc) { 0 } else { 1 }), ([long]::MaxValue - $written), $supplement.DisplayPath
        $started = $manifest.StartedUtc.Ticks
        if (-not $collections.ContainsKey($started)) { $collections[$started] = New-Object 'System.Collections.Generic.List[object]' }
        $collections[$started].Add([pscustomobject]@{ Rank = $rank; Supplement = $supplement })
    }
    foreach ($collection in $collections.Values) {
        if ($collection.Count -lt 2) { continue }
        $members = $collection.ToArray()
        $ranks = [string[]]@(foreach ($member in $members) { $member.Rank })
        [Array]::Sort([Array]$ranks, [Array]$members, [System.Collections.IComparer][System.StringComparer]::Ordinal)
        for ($index = 1; $index -lt $members.Length; $index++) {
            $members[$index].Supplement.SupersededBy = $members[0].Supplement.DisplayPath
            Write-Verbose "'$($members[$index].Supplement.DisplayPath)' is not read: it is from the same collection as '$($members[0].Supplement.DisplayPath)', which is read instead."
        }
    }

    $cabs = @($Session.Nested | Where-Object { $_.Kind -eq 'MdmCab' -and -not $_.Problem })
    $supplements = @(Get-ITSessionSupplement -Session $Session)
    $replaced = @(Get-ITSessionSupplement -Session $Session -Replaced)

    # Intune Management Extension logs.
    $imeFiles = @(foreach ($record in @(Find-ITPackageArtifact -Artifacts $artifacts -Definition $catalog.items.imeLogs)) { $record.Item.Files })
    foreach ($log in $catalog.imeLogs) {
        $source = Add-ITSessionSource -Session $Session -Record (New-ITSourceRecord -Name "IME:$($log.name)" -Kind 'Log' -Parser 'CmTrace' -Category $log.category)
        $pattern = '^' + [regex]::Escape($log.name) + '(?:-\d{8}-\d{6}|-rolled-\d{8}T\d{6}Z)?\.log$'
        $listed = @{}
        $candidates = New-Object 'System.Collections.Generic.List[object]'
        foreach ($file in $imeFiles) {
            $leaf = & $leafOf $file.Path
            if ($leaf -notmatch $pattern) { continue }
            $candidates.Add((New-ITFileReference -Origin Package -Entry $file.Location -DisplayPath $file.Path -Length $file.Length -Rank 1))
        }
        foreach ($cab in $cabs) {
            foreach ($entry in $cab.Entries) {
                if (-not $entry.Safe -or $entry.Name -notmatch $pattern) { continue }
                $candidates.Add((New-ITFileReference -Origin Cab -Entry $entry.Name -DisplayPath "$($cab.DisplayPath)/$($entry.Name)" -Length $entry.Length -Container $cab -CabEntry $entry -Rank 2))
            }
        }
        foreach ($supplement in $supplements) {
            foreach ($entry in $supplement.Entries) {
                if (-not $entry.Name.StartsWith('ime/', [System.StringComparison]::OrdinalIgnoreCase) -or (& $leafOf $entry.Name) -notmatch $pattern) { continue }
                $candidates.Add((New-ITFileReference -Origin Supplement -Entry $entry.Location -DisplayPath "$($supplement.DisplayPath)/$($entry.Name)" -Length $entry.Length -Container $supplement -Rank 3))
            }
        }
        $ordered = $candidates.ToArray()
        $orderKeys = [string[]]@(foreach ($candidate in $ordered) { '{0}|{1}|{2}' -f $candidate.Rank, (Get-ITLogFileOrder -Leaf (& $leafOf $candidate.DisplayPath)), $candidate.DisplayPath })
        # Ordinal, so both PowerShell editions choose the same file; the casts make PowerShell sort the arrays themselves.
        [Array]::Sort([Array]$orderKeys, [Array]$ordered, [System.Collections.IComparer][System.StringComparer]::Ordinal)
        foreach ($candidate in $ordered) {
            $identity = '{0}|{1}' -f (& $leafOf $candidate.DisplayPath).ToLowerInvariant(), $candidate.Length
            if ($listed.ContainsKey($identity)) { $source.SkippedCopies.Add($candidate.DisplayPath); continue }
            $listed[$identity] = $true
            Add-ITSourceFile -Source $source -File $candidate
        }
        foreach ($supplement in $replaced) {
            foreach ($entry in $supplement.Entries) {
                if ($entry.Name.StartsWith('ime/', [System.StringComparison]::OrdinalIgnoreCase) -and (& $leafOf $entry.Name) -match $pattern) {
                    $source.SkippedCopies.Add("$($supplement.DisplayPath)/$($entry.Name)")
                }
            }
        }
    }

    # Files from the MDM diagnostics cab.
    foreach ($definition in $catalog.cabFiles) {
        $source = Add-ITSessionSource -Session $Session -Record (New-ITSourceRecord -Name $definition.source -Kind 'Document' -Parser $definition.parser -Category $definition.category)
        if ($definition.parser -eq 'Registry') { $source.Kind = 'Registry' }
        foreach ($cab in $cabs) {
            foreach ($entry in $cab.Entries) {
                if (-not $entry.Safe -or $entry.Name -notmatch $definition.file) { continue }
                $file = New-ITFileReference -Origin Cab -Entry $entry.Name -DisplayPath "$($cab.DisplayPath)/$($entry.Name)" -Length $entry.Length -Container $cab -CabEntry $entry
                if ($source.Plan.Count -eq 0) { Add-ITSourceFile -Source $source -File $file } else { $source.Alternates.Add($file.DisplayPath) }
            }
        }
    }

    # Command output.
    foreach ($definition in $catalog.commands) {
        $source = Add-ITSessionSource -Session $Session -Record (New-ITSourceRecord -Name $definition.source -Kind 'Command' -Parser $definition.parser -Category $definition.category)
        $match = [pscustomobject]@{ type = 'Command'; match = $definition.match; itemName = $definition.itemName }
        foreach ($record in @(Find-ITPackageArtifact -Artifacts $artifacts -Definition $match)) {
            foreach ($file in $record.Item.Files) {
                $reference = New-ITFileReference -Origin Package -Entry $file.Location -DisplayPath $file.Path -Length $file.Length
                if ($source.Plan.Count -eq 0) { Add-ITSourceFile -Source $source -File $reference } else { $source.Alternates.Add($file.Path) }
            }
        }
    }

    # Registry exports, one source per requested key.
    foreach ($record in $artifacts) {
        if ($record.Artifact.Type -ne 'RegistryKey' -or $null -eq $record.Item) { continue }
        # Without results.xml the request is taken from the item name, which ends in ' export.reg'.
        $keyName = $record.Artifact.Request -replace ' export\.reg$', ''
        $category = $(if ($record.Catalog) { $record.Catalog.category } else { 'Other' })
        $source = Add-ITSessionSource -Session $Session -Record (New-ITSourceRecord -Name "Registry:$keyName" -Kind 'Registry' -Parser 'Registry' -Category $category)
        foreach ($file in $record.Item.Files) {
            if ($file.Path -notmatch '\.reg$') { continue }
            Add-ITSourceFile -Source $source -File (New-ITFileReference -Origin Package -Entry $file.Location -DisplayPath $file.Path -Length $file.Length)
        }
    }

    # Event logs.
    $eventFiles = New-Object 'System.Collections.Generic.List[object]'
    foreach ($record in $artifacts) {
        if ($record.Artifact.Type -ne 'Events' -or $null -eq $record.Item) { continue }
        $channel = $record.Artifact.Request -replace ' Events\.evtx$', ''
        foreach ($file in $record.Item.Files) {
            if ($file.Path -notmatch '\.evtx$') { continue }
            $eventFiles.Add([pscustomobject]@{ Channel = $channel; File = (New-ITFileReference -Origin Package -Entry $file.Location -DisplayPath $file.Path -Length $file.Length -Rank 1) })
        }
    }
    foreach ($record in @(Find-ITPackageArtifact -Artifacts $artifacts -Definition $catalog.items.eventFolder)) {
        foreach ($file in $record.Item.Files) {
            $leaf = & $leafOf $file.Path
            if ($leaf -notmatch '\.evtx$') { continue }
            $eventFiles.Add([pscustomobject]@{ Channel = ($leaf -replace '\.evtx$', '').Replace('%4', '/'); File = (New-ITFileReference -Origin Package -Entry $file.Location -DisplayPath $file.Path -Length $file.Length -Rank 2) })
        }
    }
    foreach ($cab in $cabs) {
        foreach ($entry in $cab.Entries) {
            if (-not $entry.Safe -or $entry.Name -notmatch '\.evtx$') { continue }
            $eventFiles.Add([pscustomobject]@{ Channel = ($entry.Name -replace '\.evtx$', ''); File = (New-ITFileReference -Origin Cab -Entry $entry.Name -DisplayPath "$($cab.DisplayPath)/$($entry.Name)" -Length $entry.Length -Container $cab -CabEntry $entry -Rank 3) })
        }
    }
    foreach ($supplement in $supplements) {
        foreach ($entry in $supplement.Entries) {
            if ($entry.Name -notmatch '^events/[^/]+\.evtx$') { continue }
            $channel = ((& $leafOf $entry.Name) -replace '\.evtx$', '').Replace('%4', '/')
            $eventFiles.Add([pscustomobject]@{ Channel = $channel; File = (New-ITFileReference -Origin Supplement -Entry $entry.Location -DisplayPath "$($supplement.DisplayPath)/$($entry.Name)" -Length $entry.Length -Container $supplement -Rank 4) })
        }
    }
    # By rank: results.xml, the event log folder, the cab, then supplements. A channel is named from the first file found,
    # and the package's own copy is read first, so a collector supplement beside the package changes neither the source
    # name nor the event IDs of the package's records (Import-ITSource); it names only channels the package lacks.
    $eventOrder = $eventFiles.ToArray()
    $eventKeys = [string[]]@(foreach ($item in $eventOrder) { '{0}|{1}' -f $item.File.Rank, $item.File.DisplayPath })
    [Array]::Sort([Array]$eventKeys, [Array]$eventOrder, [System.Collections.IComparer][System.StringComparer]::Ordinal)
    foreach ($item in $eventOrder) {
        $channelKey = Get-ITSourceKey -Name "EventLog:$($item.Channel)"
        $category = 'Other'
        foreach ($rule in $catalog.eventLogCategories) { if ($item.Channel.ToLowerInvariant() -match $rule.match) { $category = $rule.category; break } }
        $source = $null
        if (-not $Session.Sources.TryGetValue($channelKey, [ref] $source)) {
            $source = Add-ITSessionSource -Session $Session -Record (New-ITSourceRecord -Name "EventLog:$($item.Channel)" -Kind 'EventLog' -Parser 'EventLog' -Category $category)
        }
        $file = $item.File
        if ($file.Origin -eq 'Supplement') { Add-ITSourceFile -Source $source -File $file; continue }
        # Files come in rank order, so the first package copy of a channel is the one to read; later ones are alternates.
        if ($source.Plan.Count -eq 0) { Add-ITSourceFile -Source $source -File $file }
        else { $source.Alternates.Add($file.DisplayPath) }
    }
    foreach ($supplement in $replaced) {
        foreach ($entry in $supplement.Entries) {
            if ($entry.Name -notmatch '^events/[^/]+\.evtx$') { continue }
            $channel = ((& $leafOf $entry.Name) -replace '\.evtx$', '').Replace('%4', '/')
            $source = $null
            if (-not $Session.Sources.TryGetValue((Get-ITSourceKey -Name "EventLog:$channel"), [ref] $source)) {
                $category = 'Other'
                foreach ($rule in $catalog.eventLogCategories) { if ($channel.ToLowerInvariant() -match $rule.match) { $category = $rule.category; break } }
                $source = Add-ITSessionSource -Session $Session -Record (New-ITSourceRecord -Name "EventLog:$channel" -Kind 'EventLog' -Parser 'EventLog' -Category $category)
            }
            $source.SkippedCopies.Add("$($supplement.DisplayPath)/$($entry.Name)")
        }
    }

    # What collector supplements add besides IME logs and event logs: collector.json, and the folders of files taken
    # during collection, each read in the order the files were taken (see the description).
    $collector = Add-ITSessionSource -Session $Session -Record (New-ITSourceRecord -Name 'Supplement:Collector' -Kind 'Supplement' -Parser 'Collector' -Category 'Autopilot')
    $series = @(
        [pscustomobject]@{ Pattern = '^registry/[^/]+\.json$'; Source = (Add-ITSessionSource -Session $Session -Record (New-ITSourceRecord -Name 'Supplement:RegistrySnapshots' -Kind 'Supplement' -Parser 'RegistrySnapshot' -Category 'Autopilot')) }
        [pscustomobject]@{ Pattern = '^network/[^/]+\.json$'; Source = (Add-ITSessionSource -Session $Session -Record (New-ITSourceRecord -Name 'Supplement:NetworkSnapshots' -Kind 'Supplement' -Parser 'NetworkSnapshot' -Category 'Network')) }
        [pscustomobject]@{ Pattern = '^connectivity/[^/]+\.json$'; Source = (Add-ITSessionSource -Session $Session -Record (New-ITSourceRecord -Name 'Supplement:Connectivity' -Kind 'Supplement' -Parser 'Connectivity' -Category 'Network')) }
        [pscustomobject]@{ Pattern = '^delivery-optimization/[^/]+\.json$'; Source = (Add-ITSessionSource -Session $Session -Record (New-ITSourceRecord -Name 'Supplement:DeliveryOptimization' -Kind 'Supplement' -Parser 'DeliveryOptimization' -Category 'Network')) }
        [pscustomobject]@{ Pattern = '^administrators/[^/]+\.json$'; Source = (Add-ITSessionSource -Session $Session -Record (New-ITSourceRecord -Name 'Supplement:Administrators' -Kind 'Supplement' -Parser 'Administrators' -Category 'Identity')) }
    )
    foreach ($supplement in $supplements) {
        $collector.Files.Add("$($supplement.DisplayPath)/collector.json")
        $collector.Present = $true
        foreach ($set in $series) {
            foreach ($entry in @(Get-ITSupplementSeries -Supplement $supplement -Pattern $set.Pattern)) {
                Add-ITSourceFile -Source $set.Source -File (New-ITFileReference -Origin Supplement -Entry $entry.Location -DisplayPath "$($supplement.DisplayPath)/$($entry.Name)" -Length $entry.Length -Container $supplement)
            }
        }
    }
    foreach ($supplement in $replaced) {
        $collector.SkippedCopies.Add("$($supplement.DisplayPath)/collector.json")
        foreach ($entry in $supplement.Entries) {
            foreach ($set in $series) {
                if ($entry.Name -match $set.Pattern) { $set.Source.SkippedCopies.Add("$($supplement.DisplayPath)/$($entry.Name)") }
            }
        }
    }
    # What collector.json held that the module did not expect (Read-ITCollectorManifest), for every supplement whose
    # collector.json was read, so the status shows it with the file it came from.
    foreach ($supplement in @($supplements) + @($replaced)) {
        foreach ($warning in $supplement.Manifest.Warnings) { Add-ITSourceWarning -Source $collector -Text "$($supplement.DisplayPath)/collector.json: $warning" }
    }

    # The endpoint test of a package collected on the device (New-IntuneDiagnosticPackage): its own source, apart from
    # Supplement:Connectivity, because it ran as the signed-in account, not as SYSTEM (ranAs in each file). One file
    # per run, so the order is by name, which is the UTC time it was taken.
    $localCheck = Add-ITSessionSource -Session $Session -Record (New-ITSourceRecord -Name 'Local:Connectivity' -Kind 'Local' -Parser 'Connectivity' -Category 'Network')
    $localPattern = '^' + [regex]::Escape($script:ITLocalRecordFolder) + '/connectivity/[^/]+\.json$'
    $localFiles = @($Session.Listing.Files | Where-Object { $_.Path -cmatch $localPattern })
    $localNames = [string[]]@(foreach ($file in $localFiles) { $file.Path })
    [Array]::Sort([Array]$localNames, [Array]$localFiles, [System.Collections.IComparer][System.StringComparer]::Ordinal)
    foreach ($file in $localFiles) {
        Add-ITSourceFile -Source $localCheck -File (New-ITFileReference -Origin Package -Entry $file.Location -DisplayPath $file.Path -Length $file.Length)
    }
    # The device details New-IntuneDiagnosticPackage read from WMI (Get-ITLocalDeviceInfo), in place of the msinfo32
    # report it no longer runs by default. One file; the facts read it before msinfo32 (Read-ITDeviceInfoInput).
    $deviceInfo = Add-ITSessionSource -Session $Session -Record (New-ITSourceRecord -Name 'Local:DeviceInfo' -Kind 'Local' -Parser 'LocalDeviceInfo' -Category 'Device')
    $devicePath = "$($script:ITLocalRecordFolder)/device.json"
    foreach ($file in @($Session.Listing.Files | Where-Object { $_.Path -ceq $devicePath } | Select-Object -First 1)) {
        Add-ITSourceFile -Source $deviceInfo -File (New-ITFileReference -Origin Package -Entry $file.Location -DisplayPath $file.Path -Length $file.Length)
    }
    # What Windows' Delivery Optimization cmdlets reported (Get-ITLocalDeliveryOptimization), from 21 December 2026.
    $delivery = Add-ITSessionSource -Session $Session -Record (New-ITSourceRecord -Name 'Local:DeliveryOptimization' -Kind 'Local' -Parser 'DeliveryOptimization' -Category 'Network')
    $deliveryPath = "$($script:ITLocalRecordFolder)/delivery-optimization.json"
    foreach ($file in @($Session.Listing.Files | Where-Object { $_.Path -ceq $deliveryPath } | Select-Object -First 1)) {
        Add-ITSourceFile -Source $delivery -File (New-ITFileReference -Origin Package -Entry $file.Location -DisplayPath $file.Path -Length $file.Length)
    }
    # Who is a local administrator, and which account Windows LAPS manages (Get-ITLocalAdministrator), from 23 December 2026.
    $administrators = Add-ITSessionSource -Session $Session -Record (New-ITSourceRecord -Name 'Local:Administrators' -Kind 'Local' -Parser 'Administrators' -Category 'Identity')
    $administratorPath = "$($script:ITLocalRecordFolder)/administrators.json"
    foreach ($file in @($Session.Listing.Files | Where-Object { $_.Path -ceq $administratorPath } | Select-Object -First 1)) {
        Add-ITSourceFile -Source $administrators -File (New-ITFileReference -Origin Package -Entry $file.Location -DisplayPath $file.Path -Length $file.Length)
    }
    # How BitLocker protects each drive (Get-ITLocalBitLocker), from 24 December 2026.
    $drives = Add-ITSessionSource -Session $Session -Record (New-ITSourceRecord -Name 'Local:BitLocker' -Kind 'Local' -Parser 'BitLockerState' -Category 'Security')
    $drivePath = "$($script:ITLocalRecordFolder)/bitlocker.json"
    foreach ($file in @($Session.Listing.Files | Where-Object { $_.Path -ceq $drivePath } | Select-Object -First 1)) {
        Add-ITSourceFile -Source $drives -File (New-ITFileReference -Origin Package -Entry $file.Location -DisplayPath $file.Path -Length $file.Length)
    }
    # The computer's certificates, the Windows Hello for Business policy keys, and the domain join and hybrid join with the
    # end of NetSetup.log (Get-ITLocalCertificate, Get-ITLocalHelloPolicy, Get-ITLocalHybridJoin), and the updates Windows
    # offers (Get-ITLocalWindowsUpdate), from 27 December 2026.
    foreach ($record in @(
            @{ Name = 'Local:Certificates'; File = 'certificates.json'; Parser = 'Json'; Category = 'Identity' }
            @{ Name = 'Local:WindowsHello'; File = 'hello.json'; Parser = 'Json'; Category = 'Identity' }
            @{ Name = 'Local:HybridJoin'; File = 'hybrid-join.json'; Parser = 'Json'; Category = 'Identity' }
            @{ Name = 'Local:NetSetup'; File = 'netsetup.log'; Parser = 'Text'; Category = 'Identity' }
            @{ Name = 'Local:WindowsUpdate'; File = 'windows-update.json'; Parser = 'Json'; Category = 'Updates' })) {
        $source = Add-ITSessionSource -Session $Session -Record (New-ITSourceRecord -Name $record.Name -Kind 'Local' -Parser $record.Parser -Category $record.Category)
        $recordPath = "$($script:ITLocalRecordFolder)/$($record.File)"
        foreach ($file in @($Session.Listing.Files | Where-Object { $_.Path -ceq $recordPath } | Select-Object -First 1)) {
            Add-ITSourceFile -Source $source -File (New-ITFileReference -Origin Package -Entry $file.Location -DisplayPath $file.Path -Length $file.Length)
        }
    }
}

function Get-ITSupplementSeries {
    <#
    .SYNOPSIS
        The entries of one supplement that match a pattern, in the order they were taken.
    .DESCRIPTION
        The order of collector.json files[] first, which stays right when a time sync sets the device clock back (the
        file names and capturedUtc do not), then entries files[] does not list, by name (ordinal).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Supplement, [Parameter(Mandatory)][string] $Pattern)
    $taken = [System.Collections.Generic.Dictionary[string, int]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $place = 0
    foreach ($manifestFile in $Supplement.Manifest.Files) {
        $manifestPath = $manifestFile.Path.Replace('\', '/')
        if (-not $taken.ContainsKey($manifestPath)) { $taken[$manifestPath] = $place }
        $place++
    }
    $entries = @($Supplement.Entries | Where-Object { $_.Name -match $Pattern })
    $at = 0
    $entryOrder = [string[]]@(foreach ($entry in $entries) {
            if ($taken.TryGetValue($entry.Name, [ref]$at)) { '0|{0:D10}' -f $at } else { '1|' + $entry.Name }
        })
    [Array]::Sort([Array]$entryOrder, [Array]$entries, [System.Collections.IComparer][System.StringComparer]::Ordinal)
    foreach ($entry in $entries) { $entry }
}
