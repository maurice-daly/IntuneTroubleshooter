function ConvertTo-ITUtcValue {
    <#
    .SYNOPSIS
        Turns an ISO 8601 UTC value from JSON (a string, as ConvertFrom-ITJson keeps it, or a DateTime) into a UTC DateTime.
    .DESCRIPTION
        Returns nothing for null, empty text and text that is not a time. Callers that read a time the collector always
        writes compare the result with what they passed, and report text that was not a time.
    #>
    [CmdletBinding()]
    param([AllowNull()] $Value)
    if ($null -eq $Value -or ($Value -is [string] -and -not $Value)) { return $null }
    if ($Value -is [datetime]) { return $Value.ToUniversalTime() }
    $parsed = [datetime]::MinValue
    $styles = [System.Globalization.DateTimeStyles]'AdjustToUniversal, AssumeUniversal'
    if ([datetime]::TryParse([string]$Value, [System.Globalization.CultureInfo]::InvariantCulture, $styles, [ref] $parsed)) {
        return [datetime]::SpecifyKind($parsed, [System.DateTimeKind]::Utc)
    }
}

function Resolve-ITCapturedUtc {
    <#
    .SYNOPSIS
        When a collector file was taken: its capturedUtc, or the time in its file name when capturedUtc is missing or is
        not a time.
    .DESCRIPTION
        The collector names the files of registry/, network/ and connectivity/ <yyyyMMddTHHmmssZ>.json and writes the
        same time as capturedUtc. Returns Utc (or nothing) and Warning, which says what was found whenever capturedUtc
        could not be used, so a fallback is never silent.

        This function must not use module state: it also runs in parallel runspaces.
    #>
    [CmdletBinding()]
    param([AllowNull()] $Document, [Parameter(Mandatory)][string] $Path)
    $raw = Get-ITPropertyValue $Document capturedUtc
    $captured = ConvertTo-ITUtcValue $raw
    if ($null -ne $captured) { return [pscustomobject]@{ Utc = $captured; Warning = $null } }
    $found = $(if ($null -eq $raw -or ($raw -is [string] -and -not $raw)) { 'capturedUtc is missing' } else { "capturedUtc '$(Format-ITFoundValue $raw)' is not a recognised time" })
    $stamp = [datetime]::MinValue
    $leaf = [System.IO.Path]::GetFileNameWithoutExtension($Path)
    if ([datetime]::TryParseExact($leaf, "yyyyMMdd'T'HHmmss'Z'", [cultureinfo]::InvariantCulture, [System.Globalization.DateTimeStyles]'AdjustToUniversal, AssumeUniversal', [ref] $stamp)) {
        return [pscustomobject]@{ Utc = [datetime]::SpecifyKind($stamp, [System.DateTimeKind]::Utc); Warning = "$found; the time in the file name is used." }
    }
    [pscustomobject]@{ Utc = $null; Warning = "$found, and the file name holds no time, so when it was taken is unknown." }
}

function Read-ITRegistrySnapshot {
    <#
    .SYNOPSIS
        Reads one registry snapshot written by the Autopilot collector into the same shape Read-ITRegistryFile returns.
    .DESCRIPTION
        A snapshot is registry/<yyyyMMddTHHmmssZ>.json: {capturedUtc, keys:[{path, values:[{name, type, data}]}]}.
        Types are RegistryValueKind names; REG_* names are also accepted. DWord and QWord data are unsigned numbers;
        Binary, None and Unknown data is hex text and becomes byte[]. Values the collector withheld because their names
        suggest a secret keep the text '[not collected]'. A value that is not an object with name, type and data, or
        whose data does not fit its type (DWord outside 0 to 4294967295, for example), counts as Malformed and the rest
        of the snapshot is still read; Warnings gives the reason for the first. A type that is not a RegistryValueKind
        name is kept, with its data as text, and reported in Warnings, as are a missing capturedUtc and a missing keys
        list. The result has CapturedUtc in addition to the registry fields.

        From collector 0.3.0 a snapshot can also hold errors:[{path, error}], the keys the collector could not read on
        the device (they are absent from keys). Each becomes an item of CollectorErrors (Path, Error) and a warning,
        "The collector could not read '<path>': <error>", so a key missing for that reason is never taken as absent. An
        errors value that is not a list, or an item without a path, is reported in Warnings.
    .PARAMETER Text
        The snapshot's text, when the caller has read the file (Read-ITSnapshotState passes only the keys it needs).
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseLiteralInitializerForHashtable', '', Justification = 'Type names are counted case-sensitively, as they are written.')]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string] $Path,
        [string] $SourceFile = $Path,
        [string] $Text
    )
    $keys = [System.Collections.Generic.Dictionary[string, object]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $typeNames = @{
        REG_SZ = 'String'; REG_EXPAND_SZ = 'ExpandString'; REG_BINARY = 'Binary'; REG_DWORD = 'DWord'; REG_QWORD = 'QWord'
        REG_MULTI_SZ = 'MultiString'; REG_NONE = 'None'
    }
    $captured = $null
    $valueCount = 0
    $malformed = 0
    $failure = $null
    $warnings = New-Object 'System.Collections.Generic.List[string]'
    $firstProblem = $null
    $unknownTypes = New-Object System.Collections.Hashtable ([System.StringComparer]::Ordinal)
    # Values are made by copying this one, and read without a function call per value (see DEVELOPING.md): a snapshot
    # at the collector's limit holds 20,000 values.
    $valueTemplate = [pscustomobject]@{ PSTypeName = 'IntuneTroubleshooter.RegistryValue'; Name = $null; Type = $null; Data = $null }
    $collectorErrors = New-Object 'System.Collections.Generic.List[object]'
    try {
        $document = ConvertFrom-ITJson -Text $(if ($Text) { $Text } else { Read-ITTextFile -Path $Path })
        $time = Resolve-ITCapturedUtc -Document $document -Path $Path
        $captured = $time.Utc
        if ($time.Warning) { $warnings.Add($time.Warning) }

        # The keys the collector could not read (0.3.0 and later; absent when there were none).
        $errorList = Get-ITJsonArray (Get-ITPropertyValue $document errors)
        if ($errorList -is [System.Management.Automation.PSCustomObject]) { $warnings.Add('errors is one object, not a list; it is read as a list of one.'); $errorList = @($errorList) }
        elseif ($null -ne $errorList -and $errorList -isnot [array]) {
            $warnings.Add("errors is not a list (found '$(Format-ITFoundValue $errorList)'), so the keys the collector could not read are unknown.")
            $errorList = @()
        }
        $badErrors = 0
        foreach ($item in $errorList) {
            $errorPath = $null
            if ($item -is [System.Management.Automation.PSCustomObject]) { $errorPath = Get-ITPropertyValue $item path }
            if (-not ($errorPath -is [string] -and $errorPath)) { $badErrors++; continue }
            $message = Get-ITPropertyValue $item error
            if ($null -eq $message -or ($message -is [string] -and -not $message)) { $message = '(no reason given)' }
            $collectorErrors.Add([pscustomobject]@{ PSTypeName = 'IntuneTroubleshooter.RegistryReadError'; Path = $errorPath; Error = [string]$message })
            $warnings.Add("The collector could not read '$(Format-ITFoundValue $errorPath)': $(Format-ITFoundValue $message 300)")
        }
        if ($badErrors) { $warnings.Add("$badErrors item(s) of errors are not objects with a path and were left out.") }
        $keyList = Get-ITJsonArray (Get-ITPropertyValue $document keys)
        if ($null -eq $keyList) { $warnings.Add('keys is missing, so the snapshot holds no keys.'); $keyList = @() }
        elseif ($keyList -is [System.Management.Automation.PSCustomObject]) { $warnings.Add('keys is one object, not a list; it is read as a list of one.'); $keyList = @($keyList) }
        elseif ($keyList -isnot [array]) {
            $warnings.Add("keys is not a list (found $($keyList.GetType().Name)), so the snapshot holds no keys.")
            $malformed++
            $keyList = @()
        }
        foreach ($item in $keyList) {
            $keyPath = [string](Get-ITPropertyValue $item path)
            if (-not $keyPath) {
                $malformed++
                if ($null -eq $firstProblem) { $firstProblem = 'an item of keys has no path' }
                continue
            }
            $key = $null
            if (-not $keys.TryGetValue($keyPath, [ref] $key)) {
                $key = [pscustomobject]@{
                    PSTypeName = 'IntuneTroubleshooter.RegistryKey'
                    Path       = $keyPath
                    Values     = [System.Collections.Generic.Dictionary[string, object]]::new([System.StringComparer]::OrdinalIgnoreCase)
                }
                $keys[$keyPath] = $key
            }
            $values = $key.Values
            foreach ($value in (Get-ITJsonArray (Get-ITPropertyValue $item values))) {
                if ($null -eq $value) { continue }
                # The collector writes every value as {name, type, data}. Anything else is malformed: not an object, or
                # an object without all three (in strict mode reading a missing property is an error).
                if ($value -isnot [System.Management.Automation.PSCustomObject]) {
                    $malformed++
                    if ($null -eq $firstProblem) { $firstProblem = "a value of '$(Format-ITFoundValue $keyPath 300)' is not an object (found '$(Format-ITFoundValue $value)')" }
                    continue
                }
                try { $type = $value.type; $data = $value.data; $name = $value.name }
                catch {
                    $malformed++
                    if ($null -eq $firstProblem) { $firstProblem = "a value of '$(Format-ITFoundValue $keyPath 300)': $($_.Exception.Message)" }
                    continue
                }
                $type = [string]$type
                $mapped = $typeNames[$type]
                if ($null -ne $mapped) { $type = $mapped }
                try {
                    if ($data -is [string] -and $data -eq '[not collected]') { }
                    elseif ($type -eq 'DWord') {
                        # An unsigned 32-bit number. [long] would round a fraction, so one is refused first.
                        if (($data -is [decimal] -or $data -is [double]) -and $data % 1 -ne 0) { throw "'$(Format-ITFoundValue $data)' is not a whole number" }
                        $number = [long]$data
                        if ($number -lt 0 -or $number -gt 4294967295) { throw "'$(Format-ITFoundValue $data)' is outside 0 to 4294967295" }
                        $data = $number
                    }
                    elseif ($type -eq 'QWord') {
                        if (($data -is [decimal] -or $data -is [double]) -and $data % 1 -ne 0) { throw "'$(Format-ITFoundValue $data)' is not a whole number" }
                        $data = [uint64]$data
                    }
                    elseif ($type -eq 'MultiString') {
                        # As Get-ITJsonArray reads it: the array, the one inside {"value": [...], "Count": n}, or the
                        # value itself as the only item. Null is no strings.
                        if ($data -is [System.Management.Automation.PSCustomObject]) { $data = Get-ITJsonArray $data }
                        $data = [string[]]@(foreach ($part in $data) { $part })
                    }
                    elseif ($type -eq 'Binary' -or $type -eq 'None' -or $type -eq 'Unknown') {
                        # Pairs of hex digits, each read as a byte by PowerShell's own conversion of '0x..' (no .NET call
                        # per byte).
                        $hex = ([string]$data).Trim()
                        if ($hex.Length % 2) { throw 'the hex text has an odd length' }
                        if ($hex -notmatch '^[0-9a-fA-F]*$') { throw 'the data is not hex text' }
                        $data = [byte[]]@(foreach ($pair in ($hex -split '(..)')) { if ($pair) { [byte]('0x' + $pair) } })
                    }
                    else {
                        # String and ExpandString; any other type is kept as text and reported (never guessed).
                        if ($type -ne 'String' -and $type -ne 'ExpandString') { $unknownTypes[$type] = 1 + [int]$unknownTypes[$type] }
                        if ($null -ne $data) { $data = [string]$data }
                    }
                }
                catch {
                    $malformed++
                    if ($null -eq $firstProblem) { $firstProblem = "value '$(Format-ITFoundValue $name)' of '$(Format-ITFoundValue $keyPath 300)' (type $type): $($_.Exception.GetBaseException().Message)" }
                    continue
                }
                $name = [string]$name
                $entry = $valueTemplate.PSObject.Copy()
                $entry.Name = $name
                $entry.Type = $type
                $entry.Data = $data
                $values[$name] = $entry
                $valueCount++
            }
        }
    }
    catch { $failure = $_.Exception.GetBaseException().Message }
    if ($null -ne $firstProblem) { $warnings.Add("$malformed item(s) could not be read; the first: $firstProblem.") }
    foreach ($type in @($unknownTypes.Keys | Sort-Object)) {
        $warnings.Add("Unrecognised value type '$(Format-ITFoundValue $type)' in $($unknownTypes[$type]) value(s); their data is kept as text.")
    }

    [pscustomobject]@{
        PSTypeName  = 'IntuneTroubleshooter.Registry'
        Path        = $SourceFile
        Format      = 'Snapshot'
        CapturedUtc = $captured
        Keys        = $keys
        KeyCount    = $keys.Count
        ValueCount  = $valueCount
        Malformed   = $malformed
        CollectorErrors = $collectorErrors.ToArray()
        Warnings    = $warnings.ToArray()
        Error       = $failure
    }
}

function Read-ITCollectorManifest {
    <#
    .SYNOPSIS
        Reads collector.json from an Autopilot collector supplement and checks its schema version.
    .DESCRIPTION
        Returns the document's fields with times as UTC DateTime values. Supported is false when the schema version is
        missing or not one this module reads; the caller then leaves the supplement's content unread.

        Warnings lists what was not as docs/COLLECTOR.md describes, each with what was found: a time that is not a time
        (it reads as empty), a missing startedUtc (the collection then cannot be told from others), a missing or broken
        files[] (snapshots are then ordered by name) and files[] or boots[] items that could not be read (left out).
        Fields the module does not know are ignored.

        From collector 0.4.0 collector.json says how the collection ran: mode (Autopilot or DailyUse), modeReason,
        request and dailyUseHours. A collector before 0.4.0 writes none of them and collected in Autopilot mode with no
        request, so such a ZIP reads as Mode Autopilot and Request ''. Anything else that is not as documented is a
        warning with what was found, and is never taken for a known value: a missing mode from 0.4.0 on, or one that
        is not Autopilot or DailyUse (compared case-sensitively; Mode keeps what was found, or is empty when missing),
        a request that is not text as the collector's Request setting allows, daily-use hours that are not a number
        from 1 to 336 (DailyUseHours is then empty), hours set in a collection not in daily use, and a completionReason
        the collector does not write (kept as found).

        From collector 0.7.0 module says what became of the tests that run from the IntuneTroubleshooter module (the
        endpoints, the network settings, Delivery Optimization): ModuleOutcome and ModuleReason. Both are empty for an
        older collector; missing or not recognised from 0.7.0 on is a warning.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string] $Path,
        [Parameter(Mandatory)][int[]] $SupportedSchema
    )
    $document = ConvertFrom-ITJson -Text (Read-ITTextFile -Path $Path)
    if ($document -isnot [System.Management.Automation.PSCustomObject]) { throw 'collector.json does not hold a JSON object' }
    $warnings = New-Object 'System.Collections.Generic.List[string]'
    $readTime = {
        param($Value, [string] $Field)
        $time = ConvertTo-ITUtcValue $Value
        if ($null -eq $time -and $null -ne $Value -and -not ($Value -is [string] -and -not $Value)) { $warnings.Add("$Field '$(Format-ITFoundValue $Value)' is not a recognised time, so it is read as empty.") }
        $time
    }
    $schema = Get-ITPropertyValue $document schemaVersion
    $schemaNumber = 0

    $fileList = Get-ITJsonArray (Get-ITPropertyValue $document files)
    if ($null -eq $fileList) { $warnings.Add('files[] is missing, so snapshots are ordered by name.'); $fileList = @() }
    elseif ($fileList -is [System.Management.Automation.PSCustomObject]) { $warnings.Add('files[] is one object, not a list; it is read as a list of one.'); $fileList = @($fileList) }
    elseif ($fileList -isnot [array]) { $warnings.Add("files[] is not a list (found $($fileList.GetType().Name)), so snapshots are ordered by name."); $fileList = @() }
    $badFiles = 0
    $files = @(foreach ($file in $fileList) {
            $filePath = $(if ($file -is [System.Management.Automation.PSCustomObject]) { [string](Get-ITPropertyValue $file path) })
            if (-not $filePath) { $badFiles++; continue }
            [pscustomobject]@{
                Path         = $filePath
                SourcePath   = [string](Get-ITPropertyValue $file sourcePath)
                FirstSeenUtc = & $readTime (Get-ITPropertyValue $file firstSeenUtc) "files[] '$(Format-ITFoundValue $filePath)' firstSeenUtc"
                LastSeenUtc  = & $readTime (Get-ITPropertyValue $file lastSeenUtc) "files[] '$(Format-ITFoundValue $filePath)' lastSeenUtc"
                Sha256       = [string](Get-ITPropertyValue $file sha256)
            }
        })
    if ($badFiles) { $warnings.Add("$badFiles item(s) of files[] are not objects with a path and were left out.") }

    # What the collector left out of its ZIP to keep it small, or did not copy (docs/COLLECTOR.md, ZIP layout).
    $badDropped = 0
    $dropped = @(foreach ($entry in (Get-ITJsonArray (Get-ITPropertyValue $document dropped))) {
            if ($null -eq $entry) { continue }
            $droppedPath = $(if ($entry -is [System.Management.Automation.PSCustomObject]) { [string](Get-ITPropertyValue $entry path) })
            if (-not $droppedPath) { $badDropped++; continue }
            [pscustomobject]@{
                Path       = $droppedPath
                Reason     = [string](Get-ITPropertyValue $entry reason)
                DroppedUtc = & $readTime (Get-ITPropertyValue $entry droppedUtc) "dropped[] '$(Format-ITFoundValue $droppedPath)' droppedUtc"
            }
        })
    if ($badDropped) { $warnings.Add("$badDropped item(s) of dropped[] are not objects with a path and were left out.") }

    $badBoots = 0
    $boots = @(foreach ($boot in (Get-ITJsonArray (Get-ITPropertyValue $document boots))) {
            if ($null -eq $boot) { continue }
            if ($boot -is [string] -or $boot -is [datetime]) { [pscustomobject]@{ BootTimeUtc = & $readTime $boot 'boots[]'; FirstSeenUtc = $null } }
            elseif ($boot -is [System.Management.Automation.PSCustomObject]) {
                [pscustomobject]@{ BootTimeUtc = & $readTime (Get-ITPropertyValue $boot bootTimeUtc) 'boots[] bootTimeUtc'; FirstSeenUtc = & $readTime (Get-ITPropertyValue $boot firstSeenUtc) 'boots[] firstSeenUtc' }
            }
            else { $badBoots++ }
        })
    if ($badBoots) { $warnings.Add("$badBoots item(s) of boots[] are neither a time nor an object and were left out.") }

    $startedText = Get-ITPropertyValue $document 'startedUtc'
    $started = & $readTime $startedText 'startedUtc'
    if ($null -eq $started) {
        $missing = $null -eq $startedText -or ($startedText -is [string] -and -not $startedText)
        $what = if ($missing) { 'startedUtc is missing' } else { 'startedUtc is not a recognised time' }
        $warnings.Add("$what, so this collection cannot be told from others: a checkpoint copy of it would also be read.")
    }

    # How the collection ran (0.4.0). Before 0.4.0 the collector had only Autopilot mode and no request.
    $versionText = [string](Get-ITPropertyValue $document 'collectorVersion')
    $version = $null
    $before040 = [version]::TryParse($versionText, [ref] $version) -and $version -lt [version]'0.4.0'
    $modeValue = Get-ITPropertyValue $document 'mode'
    $mode = $null
    if ($null -eq $modeValue) {
        if ($before040) { $mode = 'Autopilot' }
        elseif ($null -ne $version) { $warnings.Add("mode is missing, though a collector $(Format-ITFoundValue $versionText) writes it, so the mode of this collection is unknown.") }
        else { $warnings.Add("mode is missing and collectorVersion '$(Format-ITFoundValue $versionText)' is not a version, so the mode of this collection is unknown.") }
    }
    elseif ($modeValue -is [string] -and ($modeValue -ceq 'Autopilot' -or $modeValue -ceq 'DailyUse')) { $mode = $modeValue }
    else {
        $mode = [string]$modeValue
        $warnings.Add("mode '$(Format-ITFoundValue $modeValue)' is not recognised (Autopilot or DailyUse), so the mode of this collection is unknown.")
    }
    $reasonValue = Get-ITPropertyValue $document 'modeReason'
    if ($null -ne $reasonValue -and $reasonValue -isnot [string]) { $warnings.Add("modeReason '$(Format-ITFoundValue $reasonValue)' is not text.") }
    $requestValue = Get-ITPropertyValue $document 'request'
    $request = $null
    if ($null -eq $requestValue) {
        if ($before040) { $request = '' }
        else { $warnings.Add('request is missing, so the request this collection was made for is unknown.') }
    }
    else {
        $request = [string]$requestValue
        if (-not ($requestValue -is [string] -and $requestValue -cmatch '^[A-Za-z0-9 ._:-]{0,64}$')) {
            $warnings.Add("request '$(Format-ITFoundValue $requestValue)' is not as the collector writes it (up to 64 letters, digits, spaces and . _ : -); it is kept as found.")
        }
    }
    $hoursValue = Get-ITPropertyValue $document 'dailyUseHours'
    $hours = $null
    $isNumber = $hoursValue -is [int] -or $hoursValue -is [long] -or $hoursValue -is [decimal] -or $hoursValue -is [double]
    if ($mode -ceq 'DailyUse') {
        if ($isNumber -and $hoursValue -ge 1 -and $hoursValue -le 336) { $hours = [double]$hoursValue }
        else { $warnings.Add("dailyUseHours '$(Format-ITFoundValue $hoursValue)' is not a number from 1 to 336, so how long this daily-use collection was to run is unknown.") }
    }
    elseif ($null -ne $hoursValue -and $null -ne $mode) { $warnings.Add("dailyUseHours '$(Format-ITFoundValue $hoursValue)' is set, but the collection is not in daily-use mode; it is not used.") }
    $completion = Get-ITPropertyValue $document 'completionReason'
    $knownReason = '^(?:(?:DeviceAndAccountSetupComplete|DeviceSetupCompleteAccountPageSkipped|DeviceSetupCompleteNoAccountPhase|DesktopSettled)(?:\+FailedItems)?|MaxAge|MaxSize|MaxStarts|LimitCheckFailed|DailyUseEnded)$'
    if ($null -ne $completion -and -not ($completion -is [string] -and ($completion -eq '' -or $completion -cmatch $knownReason))) {
        $warnings.Add("completionReason '$(Format-ITFoundValue $completion)' is not one the collector writes; it is kept as found.")
    }

    # The tests that run from the module (0.7.0).
    $moduleValue = Get-ITPropertyValue $document 'module'
    $moduleOutcome = $null
    $moduleReason = $null
    if ($null -eq $moduleValue) {
        if ($null -ne $version -and $version -ge [version]'0.7.0') { $warnings.Add("module is missing, though a collector $(Format-ITFoundValue $versionText) writes it, so what became of its tests is unknown.") }
    }
    elseif ($moduleValue -isnot [System.Management.Automation.PSCustomObject]) { $warnings.Add("module '$(Format-ITFoundValue $moduleValue)' is not an object, so what became of the collector's tests is unknown.") }
    else {
        $moduleOutcome = [string](Get-ITPropertyValue $moduleValue 'outcome')
        $moduleReason = [string](Get-ITPropertyValue $moduleValue 'reason')
        if ('NotRun', 'Off', 'NotPinned', 'Failed', 'Partly', 'Success', 'Interrupted' -cnotcontains $moduleOutcome) { $warnings.Add("module outcome '$(Format-ITFoundValue $moduleOutcome)' is not one the collector writes; it is kept as found.") }
    }
    [pscustomobject]@{
        SchemaVersion    = $schema
        Supported        = ($null -ne $schema -and [int]::TryParse([string]$schema, [ref] $schemaNumber) -and $SupportedSchema -contains $schemaNumber)
        CollectorVersion = $versionText
        StartedUtc       = $started
        CompletedUtc     = & $readTime (Get-ITPropertyValue $document 'completedUtc') 'completedUtc'
        CompletionReason = [string]$completion
        Mode             = $mode
        ModeReason       = $(if ($null -ne $reasonValue) { [string]$reasonValue })
        Request          = $request
        DailyUseHours    = $hours
        ModuleOutcome    = $moduleOutcome
        ModuleReason     = $moduleReason
        WrittenUtc       = & $readTime (Get-ITPropertyValue $document 'writtenUtc') 'writtenUtc'
        TimeZoneId       = [string](Get-ITPropertyValue $document 'timeZoneId')
        Boots            = $boots
        Files            = $files
        Dropped          = $dropped
        Warnings         = $warnings.ToArray()
        Document         = $document
    }
}
