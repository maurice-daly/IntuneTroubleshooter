function Merge-ITEventSet {
    <#
    .SYNOPSIS
        Joins the events read from several copies of one log, removing records that appear in more than one copy.
    .DESCRIPTION
        -Primary holds the events of the preferred copies (the package's own files), in file order. -Secondary holds
        the events of other copies (the MDM cab, an Autopilot collector supplement), one array per file, in rank order.

        A secondary record is a duplicate when a record with the same identity was already kept. Identity is, for
        CMTrace logs, the original time text, thread, component, type and message; for event logs, the record ID, the
        event ID and the original time. Identities are counted, so a record that genuinely appears twice in the primary
        copy and twice in a secondary copy is kept twice, not four times.

        Records are never sorted by time: each copy keeps its file order, which is the order the records were written,
        also when the device clock was set back, daylight saving time ended or the time zone changed. A record that only
        a secondary copy has goes after the record it follows in that copy and before the one it precedes, among those
        already kept (the shared records align the copies). Only where that leaves a choice, among kept records that
        the secondary copy does not have, is time used: the record goes after the kept records of the same or an earlier
        time. A copy that shares no record with what is kept is placed by time alone. The time is device local time for
        CMTrace logs and UTC for event logs; a record without one takes the time of the record before it in its copy.
        Placing by time is the limitation: a copy that shares no record with the others can be put in the wrong place
        when a clock, daylight saving or time zone change falls next to it.
    .OUTPUTS
        An object with Events and Duplicates.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseLiteralInitializerForHashtable', '', Justification = 'These hashtables need ordinal, case-sensitive keys; a literal is case-insensitive.')]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][ValidateSet('CmTrace', 'EventLog')][string] $Kind,
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]] $Primary,
        [AllowEmptyCollection()][object[]] $Secondary = @()
    )

    $secondaryEvents = New-Object 'System.Collections.Generic.List[object]'
    foreach ($set in $Secondary) { if ($null -ne $set -and @($set).Count -gt 0) { $secondaryEvents.Add($set) } }
    if ($secondaryEvents.Count -eq 0) {
        return [pscustomobject]@{ Events = $Primary; Duplicates = 0 }
    }

    # The loops below run once per record, so they avoid script block calls and .NET method calls (see ADR-0005): the
    # identity is built inline, positions are kept in hashtables (a missing key reads as $null) and arrays, and new
    # arrays are collected as the output of a loop.
    $cmTrace = $Kind -eq 'CmTrace'
    $items = $Primary
    $last = [long]0
    $keys = [string[]]@(
        foreach ($record in $items) {
            $data = $record.Data
            if ($cmTrace) { "$($record.OriginalTimestamp)|$($data['Thread'])|$($data['Component'])|$($data['Type'])|$($record.Message)" }
            else { "$($record.Record)|$($data['EventID'])|$($record.OriginalTimestamp)" }
        }
    )
    $times = [long[]]@(
        foreach ($record in $items) {
            if ($cmTrace) { $time = $record.LocalTimestamp } else { $time = $record.TimestampUtc }
            if ($null -ne $time) { $last = $time.Ticks }
            $last
        }
    )

    $duplicates = 0
    $addedTotal = 0
    for ($setIndex = 0; $setIndex -lt $secondaryEvents.Count; $setIndex++) {
        $records = [object[]]@($secondaryEvents[$setIndex])
        $kept = $items.Length

        # For each identity, the kept records that have it, earliest first: $first holds the next one not yet matched
        # and $next links each to the following one (-1 for none). Each copy is compared with everything kept before it.
        $first = New-Object System.Collections.Hashtable ([System.StringComparer]::Ordinal)
        $next = New-Object int[] $kept
        for ($index = $kept - 1; $index -ge 0; $index--) {
            $key = $keys[$index]
            $following = $first[$key]
            if ($null -eq $following) { $next[$index] = -1 } else { $next[$index] = $following }
            $first[$key] = $index
        }

        # Each record of this copy: the kept record it matches, or -1 when it is new.
        $count = $records.Length
        $match = New-Object int[] $count
        $setKeys = New-Object string[] $count
        $setTimes = New-Object long[] $count
        $added = 0
        $last = [long]0
        for ($index = 0; $index -lt $count; $index++) {
            $record = $records[$index]
            $data = $record.Data
            if ($cmTrace) {
                $key = "$($record.OriginalTimestamp)|$($data['Thread'])|$($data['Component'])|$($data['Type'])|$($record.Message)"
                $time = $record.LocalTimestamp
            }
            else {
                $key = "$($record.Record)|$($data['EventID'])|$($record.OriginalTimestamp)"
                $time = $record.TimestampUtc
            }
            if ($null -ne $time) { $last = $time.Ticks }
            $setKeys[$index] = $key
            $setTimes[$index] = $last
            $at = $first[$key]
            if ($null -eq $at) { $match[$index] = -1; $added++; continue }
            $match[$index] = $at
            $duplicates++
            if ($next[$at] -lt 0) { $first[$key] = $null } else { $first[$key] = $next[$at] }
        }
        if ($added -eq 0) { continue }
        $addedTotal += $added

        # The kept record of the next matched record, for each new record ($kept when none follows).
        $bound = New-Object int[] $count
        $nextMatch = $kept
        for ($index = $count - 1; $index -ge 0; $index--) {
            if ($match[$index] -ge 0) { $nextMatch = $match[$index] } else { $bound[$index] = $nextMatch }
        }
        # Where each new record goes: before the kept record at that position. Positions never go back, so new records
        # keep their order.
        $place = New-Object int[] $count
        $position = 0
        for ($index = 0; $index -lt $count; $index++) {
            $at = $match[$index]
            if ($at -ge 0) {
                if ($at + 1 -gt $position) { $position = $at + 1 }
                continue
            }
            $limit = $bound[$index]
            $time = $setTimes[$index]
            while ($position -lt $limit -and $times[$position] -le $time) { $position++ }
            $place[$index] = $position
        }

        # The merged order: a kept record as its position, a new record as -1 - its index in this copy.
        $newRecords = [int[]]@(for ($index = 0; $index -lt $count; $index++) { if ($match[$index] -lt 0) { $index } })
        $taken = 0
        $order = [int[]]@(
            for ($position = 0; $position -le $kept; $position++) {
                while ($taken -lt $added -and $place[$newRecords[$taken]] -le $position) { -1 - $newRecords[$taken]; $taken++ }
                if ($position -lt $kept) { $position }
            }
        )
        $previousItems = $items
        $items = [object[]]@(foreach ($at in $order) { if ($at -ge 0) { $previousItems[$at] } else { $records[-1 - $at] } })
        if ($setIndex -lt $secondaryEvents.Count - 1) {
            $previousKeys = $keys
            $previousTimes = $times
            $keys = [string[]]@(foreach ($at in $order) { if ($at -ge 0) { $previousKeys[$at] } else { $setKeys[-1 - $at] } })
            $times = [long[]]@(foreach ($at in $order) { if ($at -ge 0) { $previousTimes[$at] } else { $setTimes[-1 - $at] } })
        }
    }
    if ($addedTotal -eq 0) { return [pscustomobject]@{ Events = $Primary; Duplicates = $duplicates } }
    [pscustomobject]@{ Events = $items; Duplicates = $duplicates }
}
