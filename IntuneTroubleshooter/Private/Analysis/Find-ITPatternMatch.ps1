function Format-ITRegistryValueText {
    <#
    .SYNOPSIS
        A registry value's data as the text of a .reg export, which the flow definitions' value regexes are written for:
        'dword:0000000c' for a DWord, the text for a string, lines joined for a multi-string, hex bytes otherwise.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] $Value)
    if ($null -eq $Value) { return $null }
    $data = $Value.Data
    switch ([string]$Value.Type) {
        'DWord' {
            if ($data -is [long] -or $data -is [int]) { return 'dword:{0:x8}' -f [long]$data }
            return [string]$data
        }
        'QWord' {
            if ($null -ne $data) {
                # Data that is not a number is given as found, as for a DWord: bytes of another length than eight in a
                # .reg file, or text such as '[not collected]' in a collector snapshot. A cast would throw, and one
                # such value would stop the matching of its whole registry; -as gives null instead.
                $number = $data -as [UInt64]
                if ($null -ne $number) { return 'qword:{0:x16}' -f $number }
                if ($data -is [byte[]]) { return (($data | ForEach-Object { $_.ToString('x2') }) -join ',') }
                return [string]$data
            }
        }
        'MultiString' { return (@($data) -join "`n") }
        { $_ -in 'String', 'ExpandString' } { return [string]$data }
        default {
            if ($data -is [byte[]]) { return (($data | ForEach-Object { $_.ToString('x2') }) -join ',') }
            return [string]$data
        }
    }
}

function Find-ITPatternMatch {
    <#
    .SYNOPSIS
        Reads every source the flow patterns need and returns the records that match them, by pattern.
    .DESCRIPTION
        Each source is read once, isolated: a source that cannot be read is recorded in SourceErrors with its name and
        the reason, and the others are still read. Absent sources are not errors; coverage reports them.

        IME logs: one regex made of every pattern of the log as alternatives (anchored ones first) is tried on each
        record's message; only on a hit are the pattern that matched and the patterns that can share a record with it
        (Overlaps, see New-ITAnalysisKnowledge) looked at. Event logs: only the event IDs the patterns name are read,
        then each record is checked against the patterns for its ID (provider and 'where'). Registry: each key path is
        tried against one regex of all key patterns, then values.

        A record that matches a noise pattern is noise as a whole: its matches are left out of Matches and counted in
        Noise.

        Per-record rules of docs/DEVELOPING.md apply: matches are written to the loop's output, made by copying a
        template, and hashtables are read with the indexer.
    .OUTPUTS
        An object with Matches (pattern ID -> array of matches in source order), Noise (pattern ID -> count),
        SourcesRead (names), SourceErrors (list of text) and Unrecognised (list of objects).
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseLiteralInitializerForHashtable', '', Justification = 'Pattern IDs are case-sensitive; a literal is case-insensitive.')]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] $Session,
        [Parameter(Mandatory)] $Knowledge,
        [string[]] $Sources
    )
    $ordinal = [System.StringComparer]::Ordinal
    $bySource = New-Object System.Collections.Hashtable ([System.StringComparer]::OrdinalIgnoreCase)
    $sourceOrder = [System.Collections.Generic.List[string]]::new()
    foreach ($id in $Knowledge.PatternOrder) {
        $pattern = $Knowledge.Patterns[$id]
        if (-not $pattern.Usable) { continue }
        foreach ($source in $pattern.Source) {
            if ($Sources -and $Sources -notcontains $source) { continue }
            $group = $bySource[$source]
            if ($null -eq $group) {
                $group = [System.Collections.Generic.List[object]]::new()
                $bySource[$source] = $group
                $sourceOrder.Add($source)
            }
            $group.Add($pattern)
        }
    }

    $collected = New-Object System.Collections.Hashtable ($ordinal)
    $noiseCount = New-Object System.Collections.Hashtable ($ordinal)
    $errors = [System.Collections.Generic.List[string]]::new()
    $unrecognised = [System.Collections.Generic.List[object]]::new()
    $read = [System.Collections.Generic.List[string]]::new()
    $timings = [ordered]@{}
    $clock = [System.Diagnostics.Stopwatch]::new()
    $template = [pscustomobject]@{
        PSTypeName  = 'IntuneTroubleshooter.PatternMatch'
        PatternId   = $null
        Pattern     = $null
        Source      = $null
        SourceRank  = 0
        Seq         = 0
        TimeUtc     = $null
        LocalTime   = $null
        TimeBasis   = $null
        Order       = [long]0
        SortKey     = [decimal]0
        Thread      = $null
        Captures    = $null
        Record      = $null
    }

    # Logs and registries are parsed together first: in parallel on PowerShell 7 (Import-ITSource). Event logs are read
    # below, by event ID. If this fails, each source is still read, and reports its own error, in the loop.
    $whole = @(foreach ($sourceName in $sourceOrder) { if ($bySource[$sourceName][0].Kind -ne 'event') { $sourceName } })
    if ($whole.Count -gt 0) {
        $clock.Restart()
        Write-ITStatus "  Parsing $($whole.Count) logs and registries$(if ($PSVersionTable.PSEdition -eq 'Core') { ' in parallel' } else { ', one at a time in Windows PowerShell 5.1' }). On a large package this is the longest step."
        try { $null = Import-ITSource -Session $Session -Name $whole }
        catch { $errors.Add("The logs and registries could not be parsed together, so each was read on its own: $(Format-ITFoundValue $_.Exception.GetBaseException().Message 300)") }
        $timings['Read.Together'] = $clock.ElapsedMilliseconds
        Write-ITStatus "  Parsed in $(Format-ITStatusSeconds $clock.ElapsedMilliseconds)."
    }
    Write-ITStatus "  Matching $($sourceOrder.Count) sources against the patterns ($($sourceOrder.Count - $whole.Count) event logs are read here, by event ID)."
    $matchClock = [System.Diagnostics.Stopwatch]::StartNew()

    $rank = 0
    foreach ($sourceName in $sourceOrder) {
        $rank++
        $patterns = $bySource[$sourceName].ToArray()
        $kind = $patterns[0].Kind
        $records = $null
        $clock.Restart()
        try {
            if ($kind -eq 'event') {
                $ids = [int[]]@(@(foreach ($pattern in $patterns) { $pattern.EventIds }) | Sort-Object -Unique)
                $records = Get-ITEventRecordSet -Session $Session -Name $sourceName -EventId $ids
            }
            else { $records = Get-ITSourceData -Session $Session -Name $sourceName }
            $read.Add($sourceName)
            # A file the parser could not read is in the source's errors, not thrown: report it with the source.
            foreach ($status in @(Get-ITSourceStatus -Session $Session -Name $sourceName)) {
                foreach ($text in $status.Errors) { $errors.Add("$sourceName`: $(Format-ITFoundValue $text 300)") }
            }
        }
        catch {
            $errors.Add("$sourceName could not be read: $(Format-ITFoundValue $_.Exception.GetBaseException().Message 300)")
            continue
        }
        $timings["Read.$sourceName"] = $clock.ElapsedMilliseconds
        if ($null -eq $records) { continue }

        $clock.Restart()
        $found = $null
        try {
            switch ($kind) {
                'ime' {
                    # Anchored patterns first: when one matches at the start, it wins over a floating one.
                    $ordered = @(@($patterns | Where-Object { $null -ne $_.Head }) + @($patterns | Where-Object { $null -eq $_.Head }))
                    $prefilter = '(?-i)' + ((@(foreach ($pattern in $ordered) { '(?<{0}>{1})' -f $pattern.Marker, $pattern.Regex })) -join '|')
                    $found = @(
                        $seq = -1
                        $last = [long]0
                        foreach ($record in $records) {
                            $seq++
                            $time = $record.TimestampUtc
                            if ($null -eq $time) { $time = $record.LocalTimestamp }
                            if ($null -ne $time) { $ticks = $time.Ticks; if ($ticks -gt $last) { $last = $ticks } }
                            $message = $record.Message
                            if ($null -eq $message) { continue }
                            if (-not ($message -match $prefilter)) { continue }
                            $captured = $Matches
                            $winner = $null
                            foreach ($pattern in $ordered) { if ($null -ne $captured[$pattern.Marker]) { $winner = $pattern; break } }
                            if ($null -eq $winner) { continue }
                            $hits = @(
                                , @($winner, $captured)
                                foreach ($other in $winner.Overlaps) { if ($message -match $other.MatchRegex) { , @($other, $Matches) } }
                            )
                            foreach ($hit in $hits) {
                                $pattern = $hit[0]
                                $groups = $hit[1]
                                $captures = @{}
                                foreach ($name in $pattern.CaptureNames) { $captures[$name] = $groups[$name] }
                                $item = $template.PSObject.Copy()
                                $item.PatternId = $pattern.Id
                                $item.Pattern = $pattern
                                $item.Source = $sourceName
                                $item.SourceRank = $rank
                                $item.Seq = $seq
                                $item.TimeUtc = $record.TimestampUtc
                                $item.LocalTime = $record.LocalTimestamp
                                $item.TimeBasis = $record.TimeBasis
                                $item.Order = $last
                                $item.SortKey = [decimal]$last * 1000000000 + $rank * 10000000 + $seq
                                $item.Thread = $record.Data['Thread']
                                $item.Captures = $captures
                                $item.Record = $record
                                $item
                            }
                        }
                    )
                }
                'event' {
                    $byId = @{}
                    foreach ($pattern in $patterns) {
                        foreach ($eventId in $pattern.EventIds) {
                            $list = $byId[$eventId]
                            if ($null -eq $list) { $list = [System.Collections.Generic.List[object]]::new(); $byId[$eventId] = $list }
                            $list.Add($pattern)
                        }
                    }
                    $found = @(
                        $seq = -1
                        $last = [long]0
                        foreach ($record in $records) {
                            $seq++
                            $time = $record.TimestampUtc
                            if ($null -ne $time) { $ticks = $time.Ticks; if ($ticks -gt $last) { $last = $ticks } }
                            $data = $record.Data
                            $eventId = $data['EventID']
                            if ($null -eq $eventId) { continue }
                            $candidates = $byId[[int]$eventId]
                            if ($null -eq $candidates) { continue }
                            $fields = $data['Fields']
                            foreach ($pattern in $candidates) {
                                if ($pattern.Provider -and $data['Provider'] -ne $pattern.Provider) { continue }
                                $pass = $true
                                foreach ($condition in $pattern.Where) {
                                    $value = $null
                                    if ($null -ne $fields) { $value = $fields[$condition.Field] }
                                    if ($null -eq $value -or -not ([string]$value -match $condition.Regex)) { $pass = $false; break }
                                }
                                if (-not $pass) { continue }
                                $captures = @{ eventId = [string]$eventId }
                                foreach ($alias in $pattern.Fields.Keys) {
                                    $value = $null
                                    if ($null -ne $fields) { $value = $fields[$pattern.Fields[$alias]] }
                                    $captures[$alias] = $value
                                }
                                $item = $template.PSObject.Copy()
                                $item.PatternId = $pattern.Id
                                $item.Pattern = $pattern
                                $item.Source = $sourceName
                                $item.SourceRank = $rank
                                $item.Seq = $seq
                                $item.TimeUtc = $record.TimestampUtc
                                $item.TimeBasis = $record.TimeBasis
                                $item.Order = $last
                                $item.SortKey = [decimal]$last * 1000000000 + $rank * 10000000 + $seq
                                $item.Thread = $data['ThreadId']
                                $item.Captures = $captures
                                $item.Record = $record
                                $item
                            }
                        }
                    )
                }
                'registry' {
                    $registry = $records
                    if ($null -eq $registry.Keys) { break }
                    $prefilter = '(?:' + ((@(foreach ($pattern in $patterns) { $pattern.KeyRegex })) -join ')|(?:') + ')'
                    $found = @(
                        $seq = -1
                        foreach ($key in $registry.Keys.Values) {
                            $seq++
                            $path = $key.Path
                            if (-not ($path -match $prefilter)) { continue }
                            foreach ($pattern in $patterns) {
                                if (-not ($path -match $pattern.KeyRegex)) { continue }
                                $keyGroups = $Matches
                                foreach ($value in $key.Values.Values) {
                                    if ($pattern.ValueName) { if ($value.Name -ne $pattern.ValueName) { continue } }
                                    elseif (-not ($value.Name -match $pattern.ValueNameRegex)) { continue }
                                    $nameGroups = $Matches
                                    $text = Format-ITRegistryValueText -Value $value
                                    $valueGroups = $null
                                    if ($pattern.ValueRegex) {
                                        if ($null -eq $text -or -not ($text -match $pattern.MatchValueRegex)) {
                                            $unrecognised.Add([pscustomobject]@{ Pattern = $pattern.Id; Source = $sourceName; Field = 'value'; Value = (Format-ITFoundValue $text); Where = "$path\$($value.Name)" })
                                            continue
                                        }
                                        $valueGroups = $Matches
                                    }
                                    $captures = @{ valueName = $value.Name }
                                    foreach ($name in $pattern.CaptureNames) {
                                        if ($name -eq 'valueName') { continue }
                                        $captured = $null
                                        if ($null -ne $valueGroups) { $captured = $valueGroups[$name] }
                                        if ($null -eq $captured -and $null -ne $nameGroups -and -not $pattern.ValueName) { $captured = $nameGroups[$name] }
                                        if ($null -eq $captured) { $captured = $keyGroups[$name] }
                                        $captures[$name] = $captured
                                    }
                                    $item = $template.PSObject.Copy()
                                    $item.PatternId = $pattern.Id
                                    $item.Pattern = $pattern
                                    $item.Source = $sourceName
                                    $item.SourceRank = $rank
                                    $item.Seq = $seq
                                    $item.Order = [long]::MaxValue
                                    $item.SortKey = [decimal][long]::MaxValue * 1000000000 + $rank * 10000000 + $seq
                                    $item.Captures = $captures
                                    $item.Record = [pscustomobject]@{ Path = $path; ValueName = $value.Name; Type = [string]$value.Type; Text = $text }
                                    $item
                                }
                            }
                        }
                    )
                }
            }
        }
        catch {
            $errors.Add("$sourceName could not be matched against the flow patterns: $(Format-ITFoundValue $_.Exception.GetBaseException().Message 300)")
            continue
        }

        $timings["Match.$sourceName"] = $clock.ElapsedMilliseconds
        Write-Verbose "${sourceName}: $(if ($null -eq $found) { 0 } else { @($found).Count }) matches (read $($timings["Read.$sourceName"]) ms, matched $($timings["Match.$sourceName"]) ms)."
        # Noise: a record matched by a noise pattern (whose condition holds) is left out as a whole. A record is a log
        # line or an event (Seq), or one registry value: Seq numbers the key, so the value name is added (regression: one
        # noisy value of the Autopilot TSM key made every value of the key noise).
        $noisy = New-Object System.Collections.Hashtable
        $byValue = ($kind -eq 'registry')
        foreach ($item in $found) {
            $rule = $Knowledge.Noise[$item.PatternId]
            if ($null -eq $rule) { continue }
            $isNoise = $true
            foreach ($condition in $rule.When) {
                $value = $item.Captures[$condition.Name]
                if ($null -eq $value -or -not ([string]$value -match $condition.Regex)) { $isNoise = $false }
            }
            if ($isNoise) {
                $recordKey = $item.Seq
                if ($byValue) { $recordKey = '{0}|{1}' -f $item.Seq, $item.Record.ValueName }
                $noisy[$recordKey] = $item.PatternId
            }
        }
        foreach ($item in $found) {
            $recordKey = $item.Seq
            if ($byValue) { $recordKey = '{0}|{1}' -f $item.Seq, $item.Record.ValueName }
            $noisePattern = $noisy[$recordKey]
            if ($null -ne $noisePattern) {
                if ($noisePattern -eq $item.PatternId) { $noiseCount[$noisePattern] = 1 + [int]$noiseCount[$noisePattern] }
                continue
            }
            $list = $collected[$item.PatternId]
            if ($null -eq $list) { $list = [System.Collections.Generic.List[object]]::new(); $collected[$item.PatternId] = $list }
            $list.Add($item)
        }
    }

    $matchesById = New-Object System.Collections.Hashtable ($ordinal)
    $matchCount = 0
    foreach ($id in $collected.Keys) { $matchesById[$id] = $collected[$id].ToArray(); $matchCount += $matchesById[$id].Count }
    Write-ITStatus "  Matched in $(Format-ITStatusSeconds $matchClock.ElapsedMilliseconds): $matchCount records of $($collected.Count) patterns, from $($read.Count) of $($sourceOrder.Count) sources$(if ($errors.Count) { "; $($errors.Count) problem(s) reading sources (see Limits in the result)" })."
    [pscustomobject]@{
        Matches      = $matchesById
        Noise        = $noiseCount
        SourcesRead  = [string[]]$read.ToArray()
        SourceErrors = $errors
        Unrecognised = $unrecognised
        Timings      = $timings
    }
}

function Get-ITEventRecordSet {
    <#
    .SYNOPSIS
        Reads an event log for some event IDs, in record order, asking for at most 20 IDs at a time.
    .DESCRIPTION
        The Windows event log reader refuses an XPath filter with more than 23 'EventID=' terms ('The specified query is
        invalid', seen on Windows 11 26300 with an exported Admin channel), and the parser then reports the file as an
        error and returns nothing. Larger sets are read in parts and joined in record (EventRecordID) order, which is the
        channel's own order.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] $Session,
        [Parameter(Mandatory)][string] $Name,
        [Parameter(Mandatory)][int[]] $EventId
    )
    $size = 20
    if ($EventId.Count -le $size) { return , (Get-ITSourceData -Session $Session -Name $Name -EventId $EventId) }
    $parts = @(
        for ($start = 0; $start -lt $EventId.Count; $start += $size) {
            $end = [Math]::Min($start + $size, $EventId.Count) - 1
            foreach ($record in (Get-ITSourceData -Session $Session -Name $Name -EventId ([int[]]$EventId[$start..$end]))) { $record }
        }
    )
    if ($parts.Count -le 1) { return , [object[]]$parts }
    $keys = [long[]]@(foreach ($record in $parts) { if ($null -ne $record.Record) { [long]$record.Record } else { [long]0 } })
    $items = [object[]]$parts
    [Array]::Sort([Array]$keys, [Array]$items)
    , $items
}

function Get-ITPatternMatchList {
    <#
    .SYNOPSIS
        The matches of one pattern (an empty array when there are none).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Index, [Parameter(Mandatory)][string] $PatternId)
    $list = $Index.Matches[$PatternId]
    if ($null -eq $list) { return , @() }
    , $list
}
