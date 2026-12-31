function Read-ITLocalCollectionRecord {
    <#
    .SYNOPSIS
        Reads IntuneTroubleshooter-LocalCollection/collection.json, the record New-IntuneDiagnosticPackage writes into a
        package it collected on the device.
    .DESCRIPTION
        The record says the package was collected locally, by which kind of account, elevated or not, by which module
        version from which list, and how each item went. schemaVersion 1 is read. Anything else is never taken as normal:
        a schemaVersion other than 1 stops the reading (the layout is unknown) and sets Error; within version 1, a mode
        other than Local, an account other than System, Administrator, Service or StandardUser, an elevated that is not
        true or false, an item outcome other than Collected, NotFound, Failed, Skipped or TimedOut, an item type or source
        that is not known, and a field of the wrong kind are listed in Unrecognised with what was found (cut to 100
        characters). Fields the module does not know are ignored.

        deviceInfo (whether device.json, the device details read from WMI, was written, and why not) was added on
        19 December 2026 and is read when present: DeviceInfo says what it records, and a record without it, written
        before, has DeviceInfo empty and no note. deliveryOptimization (the same, for delivery-optimization.json) was
        added on 21 December 2026 and is read the same way into DeliveryOptimization, and localAdministrators (for
        administrators.json) and bitLocker (for bitlocker.json) on 24 December 2026 into LocalAdministrators and BitLocker. options records the switches the run was given (skipSlowItems in
        records written before 19 December 2026, includeMsInfo and the other switches after); only
        options.includeAutopilot and options.includeTpm are read (both added 20 December 2026): IncludeAutopilot and
        IncludeTpm are true or false when the record has them, empty when it does not (written before), and a value that
        is not true or false is listed in Unrecognised. They say what was asked for: AutopilotFailed says why the run with
        Intune's areas failed, from the retriedAfter of the item that then ran again without them (added 29 December 2026),
        and is empty when there was no such retry.
    .OUTPUTS
        IntuneTroubleshooter.LocalCollection.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyString()][string] $Text, [string] $SourceName = 'collection.json')
    $record = [pscustomobject]@{
        PSTypeName    = 'IntuneTroubleshooter.LocalCollection'
        CollectedBy   = 'Unknown (on the device, not by Intune)'
        Account       = $null
        Elevated      = $null
        ModuleVersion = $null
        ListDate      = $null
        StartedUtc    = $null
        FinishedUtc   = $null
        TimeZoneId    = $null
        Collected     = 0
        NotFound      = 0
        Failed        = 0
        Skipped       = 0
        TimedOut      = 0
        EndpointTest  = $null
        IncludeAutopilot = $null
        IncludeTpm    = $null
        AutopilotFailed = $null
        DeviceInfo    = $null
        DeliveryOptimization = $null
        LocalAdministrators = $null
        BitLocker     = $null
        Certificates  = $null
        WindowsHello  = $null
        HybridJoin    = $null
        WindowsUpdate = $null
        Items         = @()
        Unrecognised  = @()
        Error         = $null
    }
    $notes = New-Object 'System.Collections.Generic.List[string]'
    $quote = { param($value) "'$(Format-ITFoundValue $value)'" }
    try {
        $document = ConvertFrom-ITJson -Text $Text
        if ($document -isnot [System.Management.Automation.PSCustomObject]) { throw 'it does not hold a JSON object' }
        $schema = Get-ITPropertyValue $document 'schemaVersion'
        if ($schema -ne 1 -or ($schema -isnot [int] -and $schema -isnot [long])) { throw "its schemaVersion $(& $quote $schema) is not one this module reads (1)" }

        $mode = Get-ITPropertyValue $document 'mode'
        if ($mode -cne 'Local') { $notes.Add("mode $(& $quote $mode) is not Local") }
        $account = Get-ITPropertyValue $document 'account'
        if ($account -is [string] -and 'System', 'Administrator', 'Service', 'StandardUser' -ccontains $account) { $record.Account = $account }
        else { $notes.Add("unrecognised account $(& $quote $account)") }
        $elevated = Get-ITPropertyValue $document 'elevated'
        if ($elevated -is [bool]) { $record.Elevated = $elevated } else { $notes.Add("elevated $(& $quote $elevated) is not true or false") }
        $record.CollectedBy = $(if ($record.Account) { "$($record.Account)$(if ($record.Elevated -eq $true) { ', elevated' } elseif ($record.Elevated -eq $false) { ', not elevated' }) (on the device, not by Intune)" } else { 'Unknown (on the device, not by Intune)' })
        $version = Get-ITPropertyValue $document 'moduleVersion'
        if ($version -is [string] -and $version -match '^\d+(\.\d+){1,3}(-[A-Za-z0-9.]+)?$') { $record.ModuleVersion = $version } else { $notes.Add("moduleVersion $(& $quote $version) is not a version") }
        $listDate = Get-ITPropertyValue $document 'listDate'
        $parsed = [datetime]::MinValue
        if ($listDate -is [string] -and [datetime]::TryParseExact($listDate, 'yyyy-MM-dd', [cultureinfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::None, [ref] $parsed)) { $record.ListDate = $listDate }
        else { $notes.Add("listDate $(& $quote $listDate) is not a date (yyyy-MM-dd)") }
        foreach ($field in 'startedUtc', 'finishedUtc') {
            $raw = Get-ITPropertyValue $document $field
            $time = ConvertTo-ITUtcValue $raw
            if ($null -eq $time) { $notes.Add("$field $(& $quote $raw) is not a time") }
            elseif ($field -eq 'startedUtc') { $record.StartedUtc = $time } else { $record.FinishedUtc = $time }
        }
        $zone = Get-ITPropertyValue $document 'timeZoneId'
        if ($zone -is [string] -and $zone -and $zone.Length -le 128) { $record.TimeZoneId = $zone } else { $notes.Add("timeZoneId $(& $quote $zone) is not a time zone ID") }

        $endpoint = Get-ITPropertyValue $document 'endpointTest'
        if ($endpoint -is [System.Management.Automation.PSCustomObject]) {
            $ran = Get-ITPropertyValue $endpoint 'ran'
            $reason = Get-ITPropertyValue $endpoint 'reason'
            if ($ran -eq $true) { $record.EndpointTest = "Ran as $($record.CollectedBy): $(Format-ITFoundValue (Get-ITPropertyValue $endpoint 'summary') 300)" }
            elseif ($ran -eq $false) { $record.EndpointTest = "Not run: $(Format-ITFoundValue $reason 300)" }
            else { $notes.Add("endpointTest.ran $(& $quote $ran) is not true or false") }
        }
        else { $notes.Add("endpointTest $(& $quote $endpoint) is not an object") }

        # Optional: options.includeAutopilot (MdmDiagnosticsTool with Intune's Autopilot areas) and options.includeTpm
        # (with the tpm area too) are in records written from 20 December 2026; the other options are not read.
        if ($null -ne $document.PSObject.Properties['options']) {
            $options = Get-ITPropertyValue $document 'options'
            if ($options -is [System.Management.Automation.PSCustomObject]) {
                foreach ($option in @(@{ Field = 'includeAutopilot'; Property = 'IncludeAutopilot' }, @{ Field = 'includeTpm'; Property = 'IncludeTpm' })) {
                    if ($null -eq $options.PSObject.Properties[$option.Field]) { continue }
                    $include = Get-ITPropertyValue $options $option.Field
                    if ($include -is [bool]) { $record.($option.Property) = $include } else { $notes.Add("options.$($option.Field) $(& $quote $include) is not true or false") }
                }
            }
            elseif ($null -ne $options) { $notes.Add("options $(& $quote $options) is not an object") }
        }

        # Optional: records written before 19 December 2026 have no deviceInfo, and before 21 December 2026 no
        # deliveryOptimization, and before 23 December 2026 no localAdministrators, and before 24 December 2026 no
        # bitLocker, and before 27 December 2026 no certificates, windowsHello, hybridJoin (certificates.json,
        # hello.json, and hybrid-join.json with netsetup.log) or windowsUpdate (windows-update.json). Each says whether its file was written,
        # and what in it could not be read.
        foreach ($part in @(@{ Field = 'deviceInfo'; Property = 'DeviceInfo'; Key = 'class' }, @{ Field = 'deliveryOptimization'; Property = 'DeliveryOptimization'; Key = 'part' }, @{ Field = 'localAdministrators'; Property = 'LocalAdministrators'; Key = 'part' }, @{ Field = 'bitLocker'; Property = 'BitLocker'; Key = 'part' }, @{ Field = 'certificates'; Property = 'Certificates'; Key = 'part' }, @{ Field = 'windowsHello'; Property = 'WindowsHello'; Key = 'part' }, @{ Field = 'hybridJoin'; Property = 'HybridJoin'; Key = 'part' }, @{ Field = 'windowsUpdate'; Property = 'WindowsUpdate'; Key = 'part' })) {
            if ($null -eq $document.PSObject.Properties[$part.Field]) { continue }
            $device = Get-ITPropertyValue $document $part.Field
            if ($device -is [System.Management.Automation.PSCustomObject]) {
                $written = Get-ITPropertyValue $device 'written'
                # Assigned first: Get-ITPropertyValue returns an array as one object, which @(...) around the call would nest.
                $entries = Get-ITPropertyValue $device 'errors'
                $classErrors = @(foreach ($entry in $entries) {
                        if ($null -eq $entry) { continue }
                        if ($entry -is [System.Management.Automation.PSCustomObject]) { "$(Format-ITFoundValue (Get-ITPropertyValue $entry $part.Key)): $(Format-ITFoundValue (Get-ITPropertyValue $entry 'message') 300)" }
                        else { $notes.Add("$($part.Field).errors holds $(& $quote $entry), which is not an object") }
                    })
                if ($written -eq $true) { $record.($part.Property) = "Written: $(Format-ITFoundValue (Get-ITPropertyValue $device 'summary') 600)" }
                elseif ($written -eq $false) { $record.($part.Property) = "Not written: $(Format-ITFoundValue (Get-ITPropertyValue $device 'reason') 300)" }
                else { $notes.Add("$($part.Field).written $(& $quote $written) is not true or false") }
                if ($null -ne $record.($part.Property) -and $classErrors.Count -and $record.($part.Property) -notlike '*Not read:*') { $record.($part.Property) += " Not read: $($classErrors -join '; ')." }
            }
            else { $notes.Add("$($part.Field) $(& $quote $device) is not an object") }
        }

        $items = Get-ITPropertyValue $document 'items'
        if ($items -isnot [System.Array] -and $items -isnot [System.Collections.IList]) { $notes.Add("items $(& $quote $items) is not a list"); $items = @() }
        $outcomes = 'Collected', 'NotFound', 'Failed', 'Skipped', 'TimedOut'
        $read = New-Object 'System.Collections.Generic.List[object]'
        $itemNotes = @{}
        foreach ($item in $items) {
            if ($item -isnot [System.Management.Automation.PSCustomObject]) { $itemNotes['an item that is not an object'] = 1 + [int]$itemNotes['an item that is not an object']; continue }
            $entry = [pscustomobject]@{
                PSTypeName = 'IntuneTroubleshooter.LocalItem'
                Number     = Get-ITPropertyValue $item 'number'
                Type       = Get-ITPropertyValue $item 'type'
                Outcome    = Get-ITPropertyValue $item 'outcome'
                Reason     = Format-ITFoundValue (Get-ITPropertyValue $item 'reason') 1000
                Request    = Format-ITFoundValue (Get-ITPropertyValue $item 'request') 1000
                Source     = Get-ITPropertyValue $item 'source'
                Ran        = Format-ITFoundValue (Get-ITPropertyValue $item 'ran') 1000
                ExitCode   = Get-ITPropertyValue $item 'exitCode'
                HResult    = Get-ITPropertyValue $item 'hresult'
                DurationMs = Get-ITPropertyValue $item 'durationMs'
            }
            $retried = Get-ITPropertyValue $item 'retriedAfter'
            if ($null -ne $retried) {
                if ($retried -is [string] -and $retried.Trim()) { $record.AutopilotFailed = Format-ITFoundValue $retried 600 }
                else { $itemNotes["retriedAfter $(& $quote $retried) is not text"] = 1 }
            }
            $problem = $null
            if (-not ($entry.Number -is [int] -or $entry.Number -is [long]) -or $entry.Number -lt 1) { $problem = "number $(& $quote $entry.Number) is not an item number"; $entry.Number = $null }
            elseif ('RegistryKey', 'Command', 'Events', 'FoldersFiles' -cnotcontains $entry.Type) { $problem = "unrecognised type $(& $quote $entry.Type)" }
            elseif ($outcomes -cnotcontains $entry.Outcome) { $problem = "unrecognised outcome $(& $quote $entry.Outcome)" }
            elseif ('Documented', 'Observed', 'Both' -cnotcontains $entry.Source) { $problem = "unrecognised source $(& $quote $entry.Source)" }
            elseif ($null -ne $entry.HResult -and ($entry.HResult -isnot [string] -or $entry.HResult -notmatch '^0x[0-9a-f]{8}$')) { $problem = "hresult $(& $quote $entry.HResult) is not an HRESULT" }
            elseif ($null -ne $entry.ExitCode -and -not ($entry.ExitCode -is [int] -or $entry.ExitCode -is [long])) { $problem = "exitCode $(& $quote $entry.ExitCode) is not a number" }
            if ($problem) {
                $itemNotes[$problem] = 1 + [int]$itemNotes[$problem]
                # An outcome that is not recognised is never counted as any outcome.
                if ($outcomes -cnotcontains $entry.Outcome) { $entry.Outcome = $null }
            }
            switch ($entry.Outcome) {
                'Collected' { $record.Collected++ }
                'NotFound' { $record.NotFound++ }
                'Failed' { $record.Failed++ }
                'Skipped' { $record.Skipped++ }
                'TimedOut' { $record.TimedOut++ }
            }
            $read.Add($entry)
        }
        foreach ($key in ($itemNotes.Keys | Sort-Object)) { $notes.Add("Item $key ($($itemNotes[$key]) item(s))") }
        $record.Items = $read.ToArray()
    }
    catch { $record.Error = "$SourceName could not be read: $(Format-ITFoundValue $_.Exception.Message 300)" }
    $record.Unrecognised = $notes.ToArray()
    $record
}
