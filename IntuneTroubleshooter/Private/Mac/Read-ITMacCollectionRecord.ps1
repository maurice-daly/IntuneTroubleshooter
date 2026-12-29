function Read-ITMacCollectionRecord {
    <#
    .SYNOPSIS
        Reads collection.json, the record the macOS collector (Collector/Start-IntuneTroubleshooterMacCollector.sh)
        writes at the top of its package.
    .DESCRIPTION
        The record says the package is from a Mac, how the collector was started (by hand or by an Intune shell script),
        which collector version made it from which endpoint list, the Mac's time zone and macOS version, who was signed
        in, and how each item went. schemaVersion 1 is read. Anything else is never taken as normal: a schemaVersion
        other than 1 stops the reading (the layout is unknown) and sets Error; within version 1, a runBy other than Hand,
        Intune or Unknown, an account other than Root, an elevated that is not true or false, an item outcome other than
        Collected, NotFound, Failed, Skipped or TimedOut, an item type that is not known, and a field of the wrong kind
        are listed in Unrecognised with what was found (cut to 100 characters). Fields the module does not know are
        ignored.

        The platform is not judged here: Get-ITMacCollection decides from it whether the package is a Mac's.
    .OUTPUTS
        IntuneTroubleshooter.MacCollection.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyString()][string] $Text, [string] $SourceName = 'collection.json')
    $record = [pscustomobject]@{
        PSTypeName       = 'IntuneTroubleshooter.MacCollection'
        Platform         = $null
        Draft            = $null
        RunBy            = $null
        Account          = $null
        Elevated         = $null
        CollectedBy      = 'On the Mac; how the collector was started is not recorded'
        CollectorVersion = $null
        ListDate         = $null
        StartedUtc       = $null
        FinishedUtc      = $null
        TimeZoneId       = $null
        UtcOffset        = $null
        OsVersion        = $null
        OsBuild          = $null
        ConsoleUser      = $null
        EndpointTestRan  = $null
        EndpointTest     = $null
        AppleLogHours    = $null
        Collected        = 0
        NotFound         = 0
        Failed           = 0
        Skipped          = 0
        TimedOut         = 0
        Items            = @()
        Unrecognised     = @()
        Error            = $null
    }
    $notes = New-Object 'System.Collections.Generic.List[string]'
    $quote = { param($value) "'$(Format-ITFoundValue $value)'" }
    $text100 = { param($value) if ($value -is [string] -and $value) { Format-ITFoundValue $value } }
    try {
        $document = ConvertFrom-ITJson -Text $Text
        if ($document -isnot [System.Management.Automation.PSCustomObject]) { throw 'it does not hold a JSON object' }
        $platform = Get-ITPropertyValue $document 'platform'
        if ($platform -is [string]) { $record.Platform = $platform }
        $schema = Get-ITPropertyValue $document 'schemaVersion'
        if ($schema -ne 1 -or ($schema -isnot [int] -and $schema -isnot [long])) { throw "its schemaVersion $(& $quote $schema) is not one this module reads (1)" }

        $draft = Get-ITPropertyValue $document 'draft'
        if ($draft -is [bool]) { $record.Draft = $draft } elseif ($null -ne $draft) { $notes.Add("draft $(& $quote $draft) is not true or false") }
        $mode = Get-ITPropertyValue $document 'mode'
        if ($mode -isnot [string] -or $mode -cne 'Local') { $notes.Add("mode $(& $quote $mode) is not Local") }
        $runBy = Get-ITPropertyValue $document 'runBy'
        if ($runBy -is [string] -and 'Hand', 'Intune', 'Unknown' -ccontains $runBy) { $record.RunBy = $runBy } else { $notes.Add("unrecognised runBy $(& $quote $runBy)") }
        $account = Get-ITPropertyValue $document 'account'
        if ($account -is [string] -and $account -ceq 'Root') { $record.Account = 'Root' } else { $notes.Add("unrecognised account $(& $quote $account)") }
        $elevated = Get-ITPropertyValue $document 'elevated'
        if ($elevated -is [bool]) { $record.Elevated = $elevated } else { $notes.Add("elevated $(& $quote $elevated) is not true or false") }
        $who = $(if ($record.Account) { 'as root' } else { 'as an account that is not recorded' })
        $record.CollectedBy = switch ($record.RunBy) {
            'Hand' { "On the Mac, by hand, $who" }
            'Intune' { "On the Mac, by an Intune shell script, $who" }
            default { "On the Mac, $who; how the collector was started is not recorded" }
        }
        $version = Get-ITPropertyValue $document 'collectorVersion'
        if ($version -is [string] -and $version -match '^\d+(\.\d+){1,3}(-[A-Za-z0-9.]+)?$') { $record.CollectorVersion = $version } else { $notes.Add("collectorVersion $(& $quote $version) is not a version") }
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
        $offset = Get-ITPropertyValue $document 'utcOffset'
        if ($offset -is [string] -and $offset -match '^[+-]\d{4}$') { $record.UtcOffset = $offset } elseif ($null -ne $offset) { $notes.Add("utcOffset $(& $quote $offset) is not an offset (+hhmm)") }
        $os = Get-ITPropertyValue $document 'macOS'
        if ($os -is [System.Management.Automation.PSCustomObject]) {
            $record.OsVersion = & $text100 (Get-ITPropertyValue $os 'version')
            $record.OsBuild = & $text100 (Get-ITPropertyValue $os 'build')
            if (-not $record.OsVersion) { $notes.Add("macOS.version $(& $quote (Get-ITPropertyValue $os 'version')) is not a version") }
        }
        else { $notes.Add("macOS $(& $quote $os) is not an object") }
        $consoleUser = Get-ITPropertyValue $document 'consoleUser'
        $record.ConsoleUser = & $text100 $consoleUser
        if ($null -ne $consoleUser -and $consoleUser -isnot [string]) { $notes.Add("consoleUser $(& $quote $consoleUser) is not text") }

        $endpoint = Get-ITPropertyValue $document 'endpointTest'
        if ($endpoint -is [System.Management.Automation.PSCustomObject]) {
            $ran = Get-ITPropertyValue $endpoint 'ran'
            # Only JSON's own true and false count: the text "true", the number 1 and a list are none of them.
            if ($ran -is [bool] -and $ran) { $record.EndpointTestRan = $true; $record.EndpointTest = 'Ran as root' }
            elseif ($ran -is [bool]) { $record.EndpointTestRan = $false; $record.EndpointTest = "Not run: $(Format-ITFoundValue (Get-ITPropertyValue $endpoint 'reason') 300)" }
            else { $notes.Add("endpointTest.ran $(& $quote $ran) is not true or false") }
        }
        else { $notes.Add("endpointTest $(& $quote $endpoint) is not an object") }
        $options = Get-ITPropertyValue $document 'options'
        if ($options -is [System.Management.Automation.PSCustomObject]) {
            $hours = Get-ITPropertyValue $options 'appleLogHours'
            # The upper limit keeps the cast from failing: a number beyond [int] would otherwise end the reading of the whole record.
            if (($hours -is [int] -or $hours -is [long]) -and $hours -ge 0 -and $hours -le [int]::MaxValue) { $record.AppleLogHours = [int]$hours } elseif ($null -ne $hours) { $notes.Add("options.appleLogHours $(& $quote $hours) is not a number of hours") }
        }
        elseif ($null -ne $options) { $notes.Add("options $(& $quote $options) is not an object") }

        $items = Get-ITPropertyValue $document 'items'
        if ($items -isnot [System.Array] -and $items -isnot [System.Collections.IList]) { $notes.Add("items $(& $quote $items) is not a list"); $items = @() }
        $outcomes = 'Collected', 'NotFound', 'Failed', 'Skipped', 'TimedOut'
        $read = New-Object 'System.Collections.Generic.List[object]'
        $itemNotes = @{}
        foreach ($item in $items) {
            if ($item -isnot [System.Management.Automation.PSCustomObject]) { $itemNotes['an item that is not an object'] = 1 + [int]$itemNotes['an item that is not an object']; continue }
            $entry = [pscustomobject]@{
                PSTypeName = 'IntuneTroubleshooter.MacItem'
                Number     = Get-ITPropertyValue $item 'number'
                Type       = Get-ITPropertyValue $item 'type'
                Request    = Format-ITFoundValue (Get-ITPropertyValue $item 'request') 1000
                File       = Get-ITPropertyValue $item 'file'
                Outcome    = Get-ITPropertyValue $item 'outcome'
                Reason     = Format-ITFoundValue (Get-ITPropertyValue $item 'reason') 1000
                Seconds    = Get-ITPropertyValue $item 'seconds'
            }
            $problem = $null
            if (-not ($entry.Number -is [int] -or $entry.Number -is [long]) -or $entry.Number -lt 1) { $problem = "number $(& $quote $entry.Number) is not an item number"; $entry.Number = $null }
            elseif ('Command', 'Profiles', 'Logs', 'File', 'AppleLog', 'Endpoint' -cnotcontains $entry.Type) { $problem = "unrecognised type $(& $quote $entry.Type)" }
            elseif ($outcomes -cnotcontains $entry.Outcome) { $problem = "unrecognised outcome $(& $quote $entry.Outcome)" }
            elseif ($null -ne $entry.File -and ($entry.File -isnot [string] -or $entry.File.Length -gt 400)) { $problem = "file $(& $quote $entry.File) is not a path"; $entry.File = $null }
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
