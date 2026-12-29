function Get-ITSessionFile {
    <#
    .SYNOPSIS
        Returns a local path for a file a source reads, extracting it into the session's temporary folder when needed.
    .DESCRIPTION
        Files of a folder package are read where they are. Files in the package ZIP or a supplement ZIP are copied out
        with Expand-ITZipEntry, and files in the MDM cab with Expand-ITCabinetEntry, each into its own new folder. Files
        the source catalogue lists under neverExtract are refused. The total extracted for one session is limited by
        MaxSessionBytes. A file is extracted once per session.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] $Session,
        [Parameter(Mandatory)] $File
    )
    if ($Session.Closed) { throw 'The session is closed.' }
    if ($File.LocalPath) { return $File.LocalPath }

    $leaf = $File.DisplayPath.Replace('\', '/').Split('/')[-1]
    foreach ($pattern in (Get-ITSourceCatalog).neverExtract) {
        if ($leaf -match $pattern) { throw "'$($File.DisplayPath)' is never extracted." }
    }
    $remaining = $script:ITSettings.MaxSessionBytes - $Session.ExtractedBytes

    switch ($File.Origin) {
        'Package' {
            if ($Session.SourceType -eq 'Folder') { $File.LocalPath = $File.Entry; break }
            $result = Expand-ITZipEntry -Archive $Session.Archive -EntryName $File.Entry -Destination (New-ITTempSubfolder -TempFolder (Get-ITSessionTemp -Session $Session)) -RemainingBytes $remaining
            $Session.ExtractedBytes += $result.Length
            $File.LocalPath = $result.Path
        }
        'Supplement' {
            if ($null -eq $File.Container.Archive) { throw "The supplement '$($File.Container.DisplayPath)' is not open." }
            $result = Expand-ITZipEntry -Archive $File.Container.Archive -EntryName $File.Entry -Destination (New-ITTempSubfolder -TempFolder (Get-ITSessionTemp -Session $Session)) -RemainingBytes $remaining
            $Session.ExtractedBytes += $result.Length
            $File.LocalPath = $result.Path
        }
        'Cab' {
            if ($File.CabEntry.Length -gt $remaining) { throw "Extracting '$($File.DisplayPath)' ($($File.CabEntry.Length) bytes) would exceed the size limit for one analysis." }
            $cab = Get-ITSessionFile -Session $Session -File $File.Container.PackageFile
            $result = Expand-ITCabinetEntry -Path $cab -Entry $File.CabEntry -Destination (New-ITTempSubfolder -TempFolder (Get-ITSessionTemp -Session $Session))
            $Session.ExtractedBytes += $result.Length
            $File.LocalPath = $result.Path
        }
    }
    $File.LocalPath
}

function Resolve-ITSessionSource {
    <#
    .SYNOPSIS
        Finds a registered source by name. Event logs and registry keys the package does not have are added as absent
        sources, so asking for them is not an error and their status says they are missing.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] $Session,
        [Parameter(Mandatory)][string] $Name
    )
    $key = Get-ITSourceKey -Name $Name
    $source = $null
    if ($Session.Sources.TryGetValue($key, [ref] $source)) { return $source }
    if ($Name -match '^(?i)EventLog:.+') {
        return Add-ITSessionSource -Session $Session -Record (New-ITSourceRecord -Name $Name -Kind 'EventLog' -Parser 'EventLog' -Category 'Other')
    }
    if ($Name -match '^(?i)Registry:.+') {
        return Add-ITSessionSource -Session $Session -Record (New-ITSourceRecord -Name $Name -Kind 'Registry' -Parser 'Registry' -Category 'Other')
    }
    throw "There is no source named '$Name'. Source names are listed by Get-ITSourceStatus."
}

function Get-ITSourceCacheKey {
    <#
    .SYNOPSIS
        The cache key for a source read, which for event logs includes the event IDs asked for.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] $Source, [int[]] $EventId)
    # Not '-not $EventId': event ID 0 is a real ID, and an array holding only 0 is false.
    if ($Source.Kind -ne 'EventLog' -or $null -eq $EventId -or $EventId.Count -eq 0) { return $Source.Key }
    '{0}|{1}' -f $Source.Key, ((@($EventId | Sort-Object -Unique) | ForEach-Object { [string]$_ }) -join ',')
}

function Import-ITSource {
    <#
    .SYNOPSIS
        Parses sources of a session that are not yet in its cache. Sources asked for together are parsed together, in
        parallel on PowerShell 7.
    .DESCRIPTION
        Files are extracted one at a time (archives are not safe to share between threads), then all parse jobs run
        through Invoke-ITParallel. Copies of one log are merged with Merge-ITEventSet. Each source's status is updated:
        records, malformed records, duplicates removed, the period covered, and errors. A file that cannot be extracted
        or parsed is recorded in the source's Errors and does not stop the others.

        With -EventId, event logs are read for those event IDs only. When the whole log is already cached, it is
        filtered instead of read again. An event log with more than one copy (the package's and a collector
        supplement's) is read whole and then filtered: its copies are merged record by record, and only the merge of
        whole copies gives the log's record count and duplicates (see Complete-ITSourceRead). Later reads of it for
        other event IDs are filtered from the cache.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] $Session,
        [Parameter(Mandatory)][string[]] $Name,
        [int[]] $EventId
    )
    if ($Session.Closed) { throw 'The session is closed.' }
    # Not 'if ($EventId)': event ID 0 is a real ID, and an array holding only 0 is false.
    $filtered = $null -ne $EventId -and $EventId.Count -gt 0
    $wanted = @{}
    if ($filtered) { foreach ($id in $EventId) { $wanted[[int]$id] = $true } }

    $pending = New-Object 'System.Collections.Generic.List[object]'
    foreach ($sourceName in $Name) {
        $source = Resolve-ITSessionSource -Session $Session -Name $sourceName
        $cacheKey = Get-ITSourceCacheKey -Source $source -EventId $EventId
        if ($Session.Cache.ContainsKey($cacheKey)) { continue }
        if (@($pending | Where-Object { $_.CacheKey -eq $cacheKey -or $_.FilterKey -eq $cacheKey }).Count) { continue }
        if ($source.Kind -eq 'EventLog' -and $filtered -and $Session.Cache.ContainsKey($source.Key)) {
            $Session.Cache[$cacheKey] = Select-ITEventById -Events $Session.Cache[$source.Key] -Wanted $wanted
            continue
        }
        $whole = $source.Kind -eq 'EventLog' -and $filtered -and $source.Plan.Count -gt 1
        $pending.Add([pscustomobject]@{
                Source    = $source
                # Read whole: cached under the source's own key, and filtered into FilterKey afterwards.
                CacheKey  = $(if ($whole) { $source.Key } else { $cacheKey })
                FilterKey = $(if ($whole) { $cacheKey })
                Filtered  = ($filtered -and -not $whole)
                Jobs      = (New-Object 'System.Collections.Generic.List[object]')
            })
    }
    if ($pending.Count -eq 0) { return }

    $timeZoneId = $null
    if ($null -ne $Session.TimeZone) { $timeZoneId = $Session.TimeZone.Id }
    $jobs = New-Object 'System.Collections.Generic.List[hashtable]'
    foreach ($request in $pending) {
        $source = $request.Source
        if ($source.Parser -eq 'Collector') { continue }
        $index = 0
        foreach ($file in $source.Plan) {
            $index++
            try { $local = Get-ITSessionFile -Session $Session -File $file }
            catch {
                # The innermost message: a .NET call that fails is wrapped in "Exception calling ...", which says less.
                $source.Errors.Add("$($file.DisplayPath): $(Format-ITFoundValue $_.Exception.GetBaseException().Message 300)")
                continue
            }
            $arguments = @{ Path = $local; SourceFile = $file.DisplayPath }
            switch ($source.Parser) {
                'CmTrace' {
                    $arguments['TimeZoneId'] = $timeZoneId
                    $arguments['Source'] = $source.Name
                    $arguments['Category'] = $source.Category
                    $arguments['EventIdPrefix'] = "$($source.Name):$index"
                    $arguments['BufferChars'] = $script:ITSettings.MaxLogBufferChars
                }
                'EventLog' {
                    $arguments['Source'] = $source.Name
                    $arguments['Category'] = $source.Category
                    # The package's own copy is first in Plan (Register-ITSessionSource), so its records have the same
                    # IDs whether or not a collector supplement holds the log too.
                    $arguments['EventIdPrefix'] = $(if ($index -eq 1) { $source.Name } else { "$($source.Name):$index" })
                    if ($request.Filtered) { $arguments['EventId'] = $EventId }
                }
                'Registry' { $arguments['BufferChars'] = $script:ITSettings.MaxLogBufferChars }
            }
            if ($source.Parser -eq 'LocalDeviceInfo') {
                # One small file (device.json), read here rather than as a parallel job: its reader needs the service
                # states and start modes of Data/Facts/Services.json, the services the analysis checks (a value not
                # documented on another service is a quiet note, not a problem), and its layout
                # ($script:ITLocalDeviceClasses).
                $result = $null
                try {
                    $catalog = Get-ITFactCatalog -Name Services
                    $checked = [string[]]@(foreach ($checkedService in @($catalog.services)) { $serviceName = Get-ITPropertyValue $checkedService 'name'; if ($serviceName -is [string] -and $serviceName) { $serviceName } })
                    $result = Read-ITLocalDeviceInfo -Path $local -SourceFile $file.DisplayPath -State ([string[]]@($catalog.states)) -StartMode ([string[]]@($catalog.startModes)) -Checked $checked
                }
                catch { $result = [pscustomobject]@{ Error = "could not be read: $($_.Exception.GetBaseException().Message)"; Warnings = [string[]]@(); Malformed = 0 } }
                $request.Jobs.Add([pscustomobject]@{ Job = $null; File = $file; Result = $result })
                continue
            }
            $job = @{ Index = $jobs.Count; Parser = $source.Parser; Arguments = $arguments }
            $jobs.Add($job)
            $request.Jobs.Add([pscustomobject]@{ Job = $job; File = $file; Result = $null })
        }
    }

    $results = @()
    if ($jobs.Count -gt 0) {
        $results = Invoke-ITParallel -Jobs $jobs.ToArray() -Parallel:$Session.Parallel -ThrottleLimit $script:ITSettings.ParallelThrottleLimit
    }

    foreach ($request in $pending) {
        $source = $request.Source
        $parsed = New-Object 'System.Collections.Generic.List[object]'
        foreach ($item in $request.Jobs) {
            $result = $(if ($null -ne $item.Job) { $results[$item.Job.Index] } else { $item.Result })
            if ($result.Error) { $source.Errors.Add("$($item.File.DisplayPath): $($result.Error)") }
            if ($result.PSObject.Properties['Warnings']) {
                foreach ($warning in $result.Warnings) { Add-ITSourceWarning -Source $source -Text "$($item.File.DisplayPath): $warning" }
            }
            $parsed.Add([pscustomobject]@{ File = $item.File; Result = $result })
        }
        # One source's results that cannot be combined are its error, and the others are still combined and cached.
        $data = $null
        try { $data = Complete-ITSourceRead -Session $Session -Source $source -Parsed $parsed.ToArray() -Filtered:$request.Filtered }
        catch {
            $source.Parsed = $true
            $source.Errors.Add("The results of $($source.Name) could not be combined: $($_.Exception.GetBaseException().Message)")
        }
        $Session.Cache[$request.CacheKey] = $data
        if ($request.FilterKey) { $Session.Cache[$request.FilterKey] = Select-ITEventById -Events $data -Wanted $wanted }
    }
}

function Select-ITEventById {
    <#
    .SYNOPSIS
        The events whose event ID is a key of Wanted, in their order.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param([AllowNull()][AllowEmptyCollection()][object[]] $Events, [Parameter(Mandatory)][hashtable] $Wanted)
    , [object[]]@(foreach ($record in $Events) { if ($Wanted[[int]$record.Data['EventID']]) { $record } })
}

function Complete-ITSourceRead {
    <#
    .SYNOPSIS
        Combines the parse results of one source's files into the data cached for it, and fills in its status.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] $Session,
        [Parameter(Mandatory)] $Source,
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]] $Parsed,
        [switch] $Filtered
    )
    $Source.Parsed = $true
    $malformed = 0
    foreach ($item in $Parsed) { if ($item.Result.Malformed) { $malformed += $item.Result.Malformed } }
    $Source.Malformed = $malformed

    switch ($Source.Parser) {
        'CmTrace' {
            # The package's files are joined as the output of the loop, not record by record (see ADR-0005).
            $secondary = New-Object 'System.Collections.Generic.List[object]'
            $primary = @(
                foreach ($item in $Parsed) {
                    if (-not ($item.Result.PSObject.Properties['Events'])) { continue }
                    if ($item.File.Origin -eq 'Package') { $item.Result.Events }
                    else { $secondary.Add($item.Result.Events) }
                }
            )
            $merged = Merge-ITEventSet -Kind CmTrace -Primary $primary -Secondary $secondary.ToArray()
            $events = [object[]]$merged.Events
            $Source.Duplicates = $merged.Duplicates
            $Source.Records = $events.Count
            Set-ITSourcePeriod -Source $Source -Events $events
            return , $events
        }
        'EventLog' {
            $primary = @()
            $secondary = New-Object 'System.Collections.Generic.List[object]'
            $logRecords = $null
            $first = $null
            $last = $null
            foreach ($item in $Parsed) {
                $result = $item.Result
                if (-not ($result.PSObject.Properties['Events'])) { continue }
                if ($item.File.Origin -ne 'Supplement' -and $primary.Count -eq 0) { $primary = $result.Events }
                else { $secondary.Add($result.Events) }
                if ($result.PSObject.Properties['LogRecords']) {
                    if ($null -ne $result.LogRecords) { $logRecords = [long]$(if ($null -eq $logRecords) { 0 } else { $logRecords }) + $result.LogRecords }
                    if ($null -ne $result.LogFirstUtc -and ($null -eq $first -or $result.LogFirstUtc -lt $first)) { $first = $result.LogFirstUtc }
                    if ($null -ne $result.LogLastUtc -and ($null -eq $last -or $result.LogLastUtc -gt $last)) { $last = $result.LogLastUtc }
                }
            }
            $merged = Merge-ITEventSet -Kind EventLog -Primary $primary -Secondary $secondary.ToArray()
            $events = [object[]]$merged.Events
            $Source.Duplicates = $merged.Duplicates
            if ($Filtered) {
                # The status describes the log, not the subset asked for. Only a log with one copy is read filtered
                # (Import-ITSource), so the copy's own count is the log's and nothing was merged.
                if ($null -eq $Source.Records) { $Source.Records = $logRecords }
                if ($null -eq $Source.FirstUtc) { $Source.FirstUtc = $first; $Source.LastUtc = $last; $Source.TimeBasis = $(if ($first) { 'Utc' }) }
            }
            else {
                $Source.Records = $events.Count
                $Source.FirstUtc = $first
                $Source.LastUtc = $last
                $Source.TimeBasis = $(if ($first) { 'Utc' })
                if ($events.Count) { Set-ITSourcePeriod -Source $Source -Events $events }
            }
            return , $events
        }
        'Registry' {
            $registries = @(foreach ($item in $Parsed) { if ($item.Result.PSObject.Properties['Keys'] -and $null -ne $item.Result.Keys) { $item.Result } })
            if ($registries.Count -eq 0) { $Source.Records = 0; return $null }
            $registry = $registries[0]
            if ($registries.Count -gt 1) { $registry = Join-ITRegistry -Registry $registries }
            $Source.Records = $registry.ValueCount
            return $registry
        }
        { $_ -in 'RegistrySnapshot', 'NetworkSnapshot', 'Connectivity', 'DeliveryOptimization', 'Administrators', 'BitLockerState' } {
            # In the order Register-ITSessionSource listed them, which is the order they were taken (collector.json
            # files[]), not capturedUtc: a time sync can set the device clock back between two snapshots. A file that
            # could not be read (Error, in the source's Errors) is left out: read as empty, it would look like a state
            # with no keys, no adapters or no results.
            $property = $(if ($Source.Parser -eq 'RegistrySnapshot') { 'Keys' } elseif ($Source.Parser -eq 'NetworkSnapshot') { 'Adapters' } elseif ($Source.Parser -in 'DeliveryOptimization', 'Administrators') { 'Parts' } elseif ($Source.Parser -eq 'BitLockerState') { 'Volumes' } else { 'Results' })
            $snapshots = @(foreach ($item in $Parsed) {
                    if ($item.Result.PSObject.Properties[$property] -and $null -ne $item.Result.$property -and -not $item.Result.Error) { $item.Result }
                })
            $Source.Records = $snapshots.Count
            $times = @($snapshots | Where-Object { $null -ne $_.CapturedUtc } | ForEach-Object { $_.CapturedUtc })
            if ($times.Count) {
                $Source.FirstUtc = ($times | Measure-Object -Minimum).Minimum
                $Source.LastUtc = ($times | Measure-Object -Maximum).Maximum
                $Source.TimeBasis = 'Utc'
            }
            return , [object[]]$snapshots
        }
        'Collector' {
            $manifests = @(foreach ($supplement in (Get-ITSessionSupplement -Session $Session)) { $supplement.Manifest })
            $Source.Records = $manifests.Count
            $starts = @($manifests | Where-Object { $null -ne $_.StartedUtc } | ForEach-Object { $_.StartedUtc })
            $ends = @($manifests | ForEach-Object { if ($null -ne $_.CompletedUtc) { $_.CompletedUtc } elseif ($null -ne $_.StartedUtc) { $_.StartedUtc } })
            if ($starts.Count) { $Source.FirstUtc = ($starts | Measure-Object -Minimum).Minimum; $Source.TimeBasis = 'Utc' }
            if ($ends.Count) { $Source.LastUtc = ($ends | Measure-Object -Maximum).Maximum }
            return , [object[]]$manifests
        }
        'LocalDeviceInfo' {
            # One file. What it holds is returned even when a class could not be read (each part says why); a file
            # that could not be read at all (Error, in the source's Errors) is returned too, so a reader can say why.
            $infos = @(foreach ($item in $Parsed) { if ($item.Result.PSObject.Properties['Classes']) { $item.Result } })
            if ($infos.Count -eq 0) { $Source.Records = 0; return $null }
            $info = $infos[0]
            $Source.Records = @($info.Classes.Values | Where-Object { $_.Read }).Count
            if ($null -ne $info.CapturedUtc) { $Source.FirstUtc = $info.CapturedUtc; $Source.LastUtc = $info.CapturedUtc; $Source.TimeBasis = 'Utc' }
            return $info
        }
        default {
            $documents = @(foreach ($item in $Parsed) { if ($item.Result.PSObject.Properties['Content'] -and $null -ne $item.Result.Content) { $item.Result.Content } })
            $Source.Records = $documents.Count
            if ($documents.Count -eq 0) { return $null }
            return , $documents[0]
        }
    }
}

function Set-ITSourcePeriod {
    <#
    .SYNOPSIS
        Records the first and last times of a source's events, in UTC and device local time, and the time bases seen.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Changes only the in-memory source record.')]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseLiteralInitializerForHashtable', '', Justification = 'Time bases are compared ordinally, as before; a literal is case-insensitive.')]
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Source, [Parameter(Mandatory)][AllowEmptyCollection()][object[]] $Events)
    $firstUtc = $null; $lastUtc = $null; $firstLocal = $null; $lastLocal = $null
    # Time bases are noted in a hashtable inside the loop (no .NET method call per record: see ADR-0005) and sorted after.
    $seenBases = New-Object System.Collections.Hashtable ([System.StringComparer]::Ordinal)
    foreach ($record in $Events) {
        $utc = $record.TimestampUtc
        if ($null -ne $utc) {
            if ($null -eq $firstUtc -or $utc -lt $firstUtc) { $firstUtc = $utc }
            if ($null -eq $lastUtc -or $utc -gt $lastUtc) { $lastUtc = $utc }
        }
        $local = $record.LocalTimestamp
        if ($null -ne $local) {
            if ($null -eq $firstLocal -or $local -lt $firstLocal) { $firstLocal = $local }
            if ($null -eq $lastLocal -or $local -gt $lastLocal) { $lastLocal = $local }
        }
        $basis = $record.TimeBasis
        if ($basis) { $seenBases[$basis] = $true }
    }
    $bases = New-Object 'System.Collections.Generic.SortedSet[string]' ([System.StringComparer]::Ordinal)
    foreach ($basis in $seenBases.Keys) { $null = $bases.Add($basis) }
    $Source.FirstUtc = $firstUtc
    $Source.LastUtc = $lastUtc
    $Source.FirstLocal = $firstLocal
    $Source.LastLocal = $lastLocal
    $Source.TimeBasis = $(if ($bases.Count) { @($bases) -join ', ' })
}

function Join-ITRegistry {
    <#
    .SYNOPSIS
        Combines several parsed registry files into one; for a key in more than one, values from later files win.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][object[]] $Registry)
    $keys = New-Object 'System.Collections.Generic.Dictionary[string,object]' ([System.StringComparer]::OrdinalIgnoreCase)
    $malformed = 0
    $errors = New-Object 'System.Collections.Generic.List[string]'
    foreach ($part in $Registry) {
        $malformed += $part.Malformed
        if ($part.Error) { $errors.Add($part.Error) }
        foreach ($entry in $part.Keys.GetEnumerator()) {
            $existing = $null
            if (-not $keys.TryGetValue($entry.Key, [ref] $existing)) {
                $existing = [pscustomobject]@{
                    PSTypeName = 'IntuneTroubleshooter.RegistryKey'
                    Path       = $entry.Value.Path
                    Values     = (New-Object 'System.Collections.Generic.Dictionary[string,object]' ([System.StringComparer]::OrdinalIgnoreCase))
                }
                $keys[$entry.Key] = $existing
            }
            foreach ($value in $entry.Value.Values.GetEnumerator()) { $existing.Values[$value.Key] = $value.Value }
        }
    }
    $valueCount = 0
    foreach ($key in $keys.Values) { $valueCount += $key.Values.Count }
    [pscustomobject]@{
        PSTypeName = 'IntuneTroubleshooter.Registry'
        Path       = (@($Registry | ForEach-Object { $_.Path }) -join '; ')
        Format     = (@($Registry | ForEach-Object { $_.Format } | Sort-Object -Unique) -join ', ')
        Keys       = $keys
        KeyCount   = $keys.Count
        ValueCount = $valueCount
        Malformed  = $malformed
        Error      = $(if ($errors.Count) { $errors -join '; ' })
    }
}

function Get-ITSourceData {
    <#
    .SYNOPSIS
        Returns a source's parsed data, parsing it first if needed. This is how engines read a package.
    .DESCRIPTION
        Returns, by kind of source:
        - Logs (IME:*) and event logs (EventLog:*): an array of IntuneTroubleshooter.Event in the order written: file
          order, rolled-over files first, other copies merged in by Merge-ITEventSet. Times can go back where the
          device clock was set back or daylight saving time ended.
        - Registry exports (Registry:*): one IntuneTroubleshooter.Registry, or nothing when absent.
        - Registry snapshots (Supplement:RegistrySnapshots): an array of registries with CapturedUtc, in the order they
          were taken (see Register-ITSessionSource), which capturedUtc does not always follow.
        - Network snapshots (Supplement:NetworkSnapshots): an array of IntuneTroubleshooter.NetworkSnapshot, and
          connectivity checks (Supplement:Connectivity): an array of IntuneTroubleshooter.ConnectivityCheck, both in the
          order they were taken, as registry snapshots are. The endpoint test of a package collected on the device
          (Local:Connectivity) is an array of IntuneTroubleshooter.ConnectivityCheck too, with RanAs telling the account.
        - Collector manifests (Supplement:Collector): an array of manifests, one per collection, earliest start first.
        - What the Delivery Optimization cmdlets reported (Supplement:DeliveryOptimization, Local:DeliveryOptimization): an
          array of IntuneTroubleshooter.DeliveryOptimizationFile, in capture order.
        - Who was a local administrator (Supplement:Administrators, Local:Administrators): an array of
          IntuneTroubleshooter.AdministratorFile, in capture order.
        - How BitLocker protected each drive (Local:BitLocker): an array of one IntuneTroubleshooter.BitLockerFile.
        - The device details of a package collected on the device (Local:DeviceInfo, device.json read from WMI): one
          IntuneTroubleshooter.LocalDeviceInfo (Read-ITLocalDeviceInfo), or nothing when absent. Its Error is set when
          the file could not be read at all, and each class's part says whether it was read and, if not, why.
        - Documents (Xml:*, Json:*, Text:*, Command:*): the parsed content, or nothing when absent.
        An absent source returns an empty array or nothing; check Get-ITSourceStatus to tell absent from empty.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] $Session,
        [Parameter(Mandatory)][string] $Name,
        [int[]] $EventId
    )
    $source = Resolve-ITSessionSource -Session $Session -Name $Name
    $cacheKey = Get-ITSourceCacheKey -Source $source -EventId $EventId
    if (-not $Session.Cache.ContainsKey($cacheKey)) { Import-ITSource -Session $Session -Name $source.Name -EventId $EventId }
    $data = $Session.Cache[$cacheKey]
    if ($source.Kind -in 'Log', 'EventLog' -or $source.Parser -in 'RegistrySnapshot', 'NetworkSnapshot', 'Connectivity', 'DeliveryOptimization', 'Administrators', 'BitLockerState', 'Collector') {
        if ($null -eq $data) { return , @() }
        return , [object[]]$data
    }
    $data
}

function Get-ITSourceStatus {
    <#
    .SYNOPSIS
        Lists a session's sources: whether each is in the package, which files it is read from and, once parsed, the
        records found, malformed records, duplicates removed, the period covered, errors (what could not be read) and
        warnings (what was read but not as expected: unrecognised values, missing fields, fallbacks), each with its file.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] $Session,
        [string[]] $Name
    )
    $sources = @($(if ($Name) { foreach ($sourceName in $Name) { Resolve-ITSessionSource -Session $Session -Name $sourceName } } else { $Session.Sources.Values }))
    $names = [string[]]@(foreach ($source in $sources) { $source.Name })
    [Array]::Sort([Array]$names, [Array]$sources, [System.Collections.IComparer][System.StringComparer]::OrdinalIgnoreCase)
    foreach ($source in $sources) {
        [pscustomobject]@{
            PSTypeName    = 'IntuneTroubleshooter.SourceStatus'
            Name          = $source.Name
            Kind          = $source.Kind
            Category      = $source.Category
            Present       = $source.Present
            Parsed        = $source.Parsed
            Records       = $source.Records
            Malformed     = $source.Malformed
            Duplicates    = $source.Duplicates
            FirstUtc      = $source.FirstUtc
            LastUtc       = $source.LastUtc
            FirstLocal    = $source.FirstLocal
            LastLocal     = $source.LastLocal
            TimeBasis     = $source.TimeBasis
            Files         = $source.Files.ToArray()
            Alternates    = $source.Alternates.ToArray()
            SkippedCopies = $source.SkippedCopies.ToArray()
            Errors        = $source.Errors.ToArray()
            Warnings      = $source.Warnings.ToArray()
        }
    }
}

function Resolve-ITDeviceTimeZone {
    <#
    .SYNOPSIS
        Works out the device's time zone from the package, so device-local log times can be converted to UTC.
    .DESCRIPTION
        Uses the 'Timezone' property of DiagnosticsFrameworkData.json in the MDM cab (a Windows time zone ID written
        when the package was collected) and, when there is none, the time zone a collector supplement recorded, then the
        one in the record of a package collected on the device (IntuneTroubleshooter-LocalCollection/collection.json;
        such a package has no DiagnosticsFrameworkData.json, as its MDM cab holds only MDMDiagReport.xml and three event
        logs, or has no MDM cab at all when collected before 20 December 2026). When they differ, the first is used and a limitation added: log times written before the
        change are then out by the difference. Without any, or when the ID is not known on this computer, the time zone
        is unknown and device-local times are left unconverted (TimeBasis Unknown).
    .OUTPUTS
        An object with Id, Source and Info (TimeZoneInfo), or Id and Info empty when unknown.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Session)

    $candidates = New-Object 'System.Collections.Generic.List[object]'
    $document = $null
    # Why the package's own time zone is not used, when it is not: reported with the limitation below.
    $unread = $null
    try {
        $document = Get-ITSourceData -Session $Session -Name 'Json:DiagnosticsFrameworkData'
        $errors = @((Get-ITSourceStatus -Session $Session -Name 'Json:DiagnosticsFrameworkData').Errors)
        if ($errors.Count) { $unread = "Json:DiagnosticsFrameworkData could not be read: $($errors -join '; ')" }
    }
    catch { $unread = "Json:DiagnosticsFrameworkData could not be read: $($_.Exception.GetBaseException().Message)" }
    if ($null -ne $document) {
        $found = Find-ITJsonProperty -InputObject $document -PropertyId 'Timezone'
        if ($found) { $candidates.Add([pscustomobject]@{ Id = [string]$found; Source = 'DiagnosticsFrameworkData.json' }) }
        else { $unread = 'Json:DiagnosticsFrameworkData has no Timezone property.' }
    }
    if ($null -ne $unread) { $Session.Limitations.Add("The device time zone was not taken from the package. $unread") }
    foreach ($supplement in (Get-ITSessionSupplement -Session $Session)) {
        if ($supplement.Manifest.TimeZoneId) { $candidates.Add([pscustomobject]@{ Id = [string]$supplement.Manifest.TimeZoneId; Source = "$($supplement.DisplayPath)/collector.json" }) }
    }
    # A package collected on the device has no DiagnosticsFrameworkData.json (New-IntuneDiagnosticPackage runs
    # MdmDiagnosticsTool with -out, which does not write it), so the time zone its record holds is the one it has. PSObject.Properties: a session built by older code has no such property.
    $local = $(if ($Session.PSObject.Properties['LocalCollection']) { $Session.LocalCollection })
    if ($null -ne $local -and $local.TimeZoneId) {
        $candidates.Add([pscustomobject]@{ Id = [string]$local.TimeZoneId; Source = "$($script:ITLocalRecordFolder)/collection.json" })
    }

    $distinct = @($candidates | ForEach-Object { $_.Id.Trim() } | Sort-Object -Unique)
    if ($distinct.Count -gt 1) {
        $from = (@($candidates | ForEach-Object { $_.Source }) -join ', ')
        $Session.Limitations.Add("The package's sources give different time zones ($(@($distinct | ForEach-Object { Format-ITFoundValue $_ }) -join ', ') in $from). '$(Format-ITFoundValue $candidates[0].Id)' is used, so times logged before the change may be out by the difference.")
    }
    foreach ($candidate in $candidates) {
        $info = Get-ITTimeZone -Id $candidate.Id
        if ($null -ne $info) {
            Write-Verbose "Device time zone '$($info.Id)' from $($candidate.Source)."
            return [pscustomobject]@{ Id = $info.Id; Source = $candidate.Source; Info = $info }
        }
        $Session.Limitations.Add("The device time zone '$(Format-ITFoundValue $candidate.Id)' from $($candidate.Source) is not known on this computer.")
    }
    if ($candidates.Count -eq 0) {
        $Session.Limitations.Add("The device time zone is not in the package$(if ($null -ne $unread) { ' or could not be read' }), so times in IME logs are device local time and are not converted to UTC.")
    }
    [pscustomobject]@{ Id = $null; Source = $null; Info = $null }
}

function Find-ITJsonProperty {
    <#
    .SYNOPSIS
        Searches parsed JSON for an object whose propertyId is the given name and returns its value.
    #>
    [CmdletBinding()]
    param([AllowNull()] $InputObject, [Parameter(Mandatory)][string] $PropertyId, [int] $Depth = 0)
    if ($null -eq $InputObject -or $Depth -gt 32) { return }
    if ($InputObject -is [string] -or $InputObject.GetType().IsPrimitive) { return }
    if ($InputObject -is [System.Collections.IEnumerable] -and $InputObject -isnot [System.Collections.IDictionary]) {
        foreach ($item in $InputObject) {
            $value = Find-ITJsonProperty -InputObject $item -PropertyId $PropertyId -Depth ($Depth + 1)
            if ($null -ne $value) { return $value }
        }
        return
    }
    $id = Get-ITPropertyValue -InputObject $InputObject -Name 'propertyId'
    if ($id -is [string] -and $id -eq $PropertyId) {
        $value = Get-ITPropertyValue -InputObject $InputObject -Name 'value'
        if ($null -ne $value) { return $value }
    }
    $properties = $(if ($InputObject -is [System.Collections.IDictionary]) { @($InputObject.Values) } else { @($InputObject.PSObject.Properties | ForEach-Object { $_.Value }) })
    foreach ($child in $properties) {
        $value = Find-ITJsonProperty -InputObject $child -PropertyId $PropertyId -Depth ($Depth + 1)
        if ($null -ne $value) { return $value }
    }
}
