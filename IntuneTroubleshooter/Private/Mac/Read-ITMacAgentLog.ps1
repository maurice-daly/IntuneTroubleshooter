function Read-ITMacAgentLog {
    <#
    .SYNOPSIS
        Reads the text of one log of the Microsoft Intune agent on a Mac (IntuneMDMDaemon*.log, IntuneMDMAgent*.log)
        into normalised events, the same kind the IME log reader gives.
    .DESCRIPTION
        A record is one line of six parts separated by ' | ':
            2026-12-28 00:23:39:852 | IntuneMDM-Daemon | I | 5712 | SidecarDaemonLifecycleManager | Initializing service.
        time (to the millisecond), process, level (I, W or E), thread, the part of the agent that wrote it, and the
        message. A message can go on over further lines that have no time; they are joined to the record with a line
        feed, up to -MaxMessageChars (the rest is counted, not kept). The form is as seen on a Mac with agent 2611.024
        (docs/MACOS-COLLECTOR.md); Microsoft does not document it.

        The log does not say whether its times are the Mac's local time or UTC, so the caller says which
        (-TimeMode, from Get-ITMacAgentTimeMode): Utc, Local (converted with -TimeZone, as ConvertTo-ITUtcTime does) or
        Unknown (the time is kept as written, the UTC time is empty and the basis is Unknown).

        Nothing is guessed: a line before the first record, a first part that is not a time, and a line with fewer than
        six parts are counted as malformed; a level other than I, W and E gives Severity Unknown and is counted in
        Warnings.

        This function must not use module state.
    .OUTPUTS
        An object with Events, Records, Malformed, Warnings and Error.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseLiteralInitializerForHashtable', '', Justification = 'These hashtables need ordinal, case-sensitive keys; a literal is case-insensitive.')]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyString()][string] $Text,
        [ValidateSet('Utc', 'Local', 'Unknown')][string] $TimeMode = 'Unknown',
        [System.TimeZoneInfo] $TimeZone,
        [string] $Source = 'Agent',
        [string] $SourceFile,
        [string] $Category = 'Agent',
        [string] $EventIdPrefix = $Source,
        [ValidateRange(200, 1000000)][int] $MaxMessageChars = 20000
    )
    $warnings = New-Object 'System.Collections.Generic.List[string]'
    $events = New-Object 'System.Collections.Generic.List[object]'
    $result = [pscustomobject]@{ Events = @(); Records = 0; Malformed = 0; Warnings = @(); Error = $null }
    $template = [pscustomobject]@{
        PSTypeName        = 'IntuneTroubleshooter.Event'
        EventId           = $null
        TimestampUtc      = $null
        LocalTimestamp    = $null
        OriginalTimestamp = $null
        TimeBasis         = $null
        Source            = $Source
        Category          = $Category
        Operation         = $null
        CorrelationId     = $null
        ApplicationId     = $null
        ScriptId          = $null
        UserContext       = $null
        Severity          = $null
        Message           = $null
        SourceFile        = $SourceFile
        Record            = $null
        Data              = $null
    }
    $head = New-Object System.Text.RegularExpressions.Regex('^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}):(\d{3}) \| ([^|]*?) \| ([^|]*?) \| ([^|]*?) \| ([^|]*?) \| ?(.*)$', [System.Text.RegularExpressions.RegexOptions]'Compiled, CultureInvariant')
    $looksLikeTime = New-Object System.Text.RegularExpressions.Regex('^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}', [System.Text.RegularExpressions.RegexOptions]'Compiled, CultureInvariant')
    $culture = [System.Globalization.CultureInfo]::InvariantCulture
    $styles = [System.Globalization.DateTimeStyles]::None
    $utcKind = [System.DateTimeKind]::Utc
    $texts = New-Object System.Collections.Hashtable ([System.StringComparer]::Ordinal)
    $seconds = New-Object System.Collections.Hashtable ([System.StringComparer]::Ordinal)
    $offsets = @{}
    $unknownLevels = New-Object System.Collections.Hashtable ([System.StringComparer]::Ordinal)
    $malformed = 0
    $unreadTimes = 0
    $cut = 0
    $ambiguous = 0
    $current = $null
    $lineNumber = 0
    try {
        if ($TimeMode -eq 'Local' -and $null -eq $TimeZone) { $TimeMode = 'Unknown'; $warnings.Add('The times are the Mac''s local time, and its time zone is not known on this computer, so they are not converted to UTC.') }
        $reader = New-Object System.IO.StringReader($Text)
        while ($true) {
            $line = $reader.ReadLine()
            if ($null -eq $line) { break }
            $lineNumber++
            $found = $head.Match($line)
            if (-not $found.Success) {
                if ($line.Length -eq 0 -and $null -eq $current) { continue }
                # A line that starts like a record and is not one is never joined to the record before it.
                if ($null -eq $current -or $looksLikeTime.IsMatch($line)) { $malformed++; $current = $null; continue }
                if ($current.Message.Length -ge $MaxMessageChars) { $cut++; continue }
                $current.Message = $current.Message + "`n" + $line
                if ($current.Message.Length -gt $MaxMessageChars) { $current.Message = $current.Message.Substring(0, $MaxMessageChars); $cut++ }
                continue
            }
            $groups = $found.Groups
            $secondText = $groups[1].Value
            $whole = $seconds[$secondText]
            if ($null -eq $whole) {
                $parsed = [datetime]::MinValue
                if ([datetime]::TryParseExact($secondText, 'yyyy-MM-dd HH:mm:ss', $culture, $styles, [ref] $parsed)) { $whole = $parsed } else { $whole = $false }
                $seconds[$secondText] = $whole
            }
            $written = $null
            if ($whole -is [datetime]) { $written = $whole.AddMilliseconds([int]$groups[2].Value) } else { $unreadTimes++ }
            $utc = $null
            $local = $null
            $basis = 'Unknown'
            if ($null -ne $written) {
                switch ($TimeMode) {
                    'Utc' {
                        $utc = [datetime]::SpecifyKind($written, $utcKind)
                        $basis = 'Utc'
                        if ($null -ne $TimeZone) { $local = [datetime]::SpecifyKind([System.TimeZoneInfo]::ConvertTimeFromUtc($utc, $TimeZone), [System.DateTimeKind]::Unspecified) }
                    }
                    'Local' {
                        $local = $written
                        # The offset is worked out once for each hour that has no daylight saving change in it.
                        $hourKey = $secondText.Substring(0, 13)
                        $offset = $offsets[$hourKey]
                        if ($null -eq $offset) {
                            $hourStart = $whole.AddMinutes(-$whole.Minute).AddSeconds(-$whole.Second)
                            $hourEnd = $hourStart.AddMinutes(59).AddSeconds(59)
                            if ($TimeZone.IsAmbiguousTime($hourStart) -or $TimeZone.IsInvalidTime($hourStart) -or $TimeZone.IsAmbiguousTime($hourEnd) -or $TimeZone.IsInvalidTime($hourEnd) -or $TimeZone.GetUtcOffset($hourStart) -ne $TimeZone.GetUtcOffset($hourEnd)) { $offset = $false }
                            else { $offset = $TimeZone.GetUtcOffset($hourStart) }
                            $offsets[$hourKey] = $offset
                        }
                        if ($offset -is [timespan]) { $utc = [datetime]::SpecifyKind($written - $offset, $utcKind); $basis = 'DeviceTimeZone' }
                        else {
                            $converted = ConvertTo-ITUtcTime -LocalTime $written -TimeZone $TimeZone
                            $utc = $converted.Utc
                            $basis = $converted.TimeBasis
                            if ($basis -eq 'Ambiguous') { $ambiguous++ }
                        }
                    }
                    default { $local = $written }
                }
            }
            $level = $groups[4].Value
            $severity = 'Unknown'
            if ($level -ceq 'I') { $severity = 'Information' } elseif ($level -ceq 'W') { $severity = 'Warning' } elseif ($level -ceq 'E') { $severity = 'Error' }
            else { $unknownLevels[$level] = 1 + [int]$unknownLevels[$level] }
            $process = $groups[3].Value
            $shared = $texts[$process]
            if ($null -eq $shared) { $texts[$process] = $process } else { $process = $shared }
            $part = $groups[6].Value
            $shared = $texts[$part]
            if ($null -eq $shared) { $texts[$part] = $part } else { $part = $shared }
            $item = $template.PSObject.Copy()
            $item.EventId = "$EventIdPrefix#$lineNumber"
            $item.TimestampUtc = $utc
            $item.LocalTimestamp = $local
            $item.OriginalTimestamp = "$secondText`:$($groups[2].Value)"
            $item.TimeBasis = $basis
            $item.Severity = $severity
            $item.Message = $groups[7].Value
            $item.Record = $lineNumber
            $item.Data = @{ Component = $part; Process = $process; Type = $level; Thread = $groups[5].Value }
            $events.Add($item)
            $current = $item
        }
    }
    catch { $result.Error = "The agent log could not be read: $(Format-ITFoundValue $_.Exception.GetBaseException().Message 300)" }
    if ($malformed) { $warnings.Add("$malformed line(s) are not in the form of an agent log record and belong to none; they were left out.") }
    if ($unreadTimes) { $warnings.Add("$unreadTimes record(s) have a time that is not one; their time is empty.") }
    if ($cut) { $warnings.Add("$cut line(s) of messages longer than $MaxMessageChars characters were left out.") }
    if ($ambiguous) { $warnings.Add("$ambiguous record(s) are from an hour in which the clock changed; their UTC time may be one hour out.") }
    foreach ($level in @($unknownLevels.Keys | Sort-Object)) { $warnings.Add("Unrecognised level '$(Format-ITFoundValue $level 20)' in $($unknownLevels[$level]) record(s), shown as Severity Unknown.") }
    $result.Events = $events.ToArray()
    $result.Records = $events.Count
    $result.Malformed = $malformed
    $result.Warnings = $warnings.ToArray()
    $result
}

function Get-ITMacAgentTimeMode {
    <#
    .SYNOPSIS
        Whether the agent log of this Mac package is written in UTC or in the Mac's local time, from the collector's own
        comparison in commands/time.txt; Unknown when the package cannot tell.
    .DESCRIPTION
        Microsoft does not say which it is. The collector writes two lines for the newest agent log: when the file was
        last changed, in UTC, and how its last record starts. The record is from the moment the file was changed, so the
        difference between the two, to the quarter hour, is the log's offset from UTC:
        - no difference, and the Mac's zone was at UTC then: both readings give the same times (Utc, and Why says that
          the package does not settle the question);
        - no difference, and the zone was not at UTC: the log is in UTC;
        - the zone's offset: the log is in local time;
        - anything else, or lines that are missing or not in that form: Unknown, with what was found.
        Nothing is assumed: with Unknown the records keep the time as written and have no UTC time.
    .OUTPUTS
        An object with Mode (Utc, Local or Unknown), Why and Settled (true when the package itself shows which it is).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Session)
    $answer = [pscustomobject]@{ Mode = 'Unknown'; Why = $null; Settled = $false }
    $read = Read-ITMacText -Session $Session -Path 'commands/time.txt'
    if (-not $read.Found -or $read.Error) { $answer.Why = "Whether the agent log is in local time or UTC cannot be told: $(if ($read.Error) { "$($read.Path) could not be read ($($read.Error))" } else { $read.Reason })"; return $answer }
    $changed = $null
    $last = $null
    $culture = [System.Globalization.CultureInfo]::InvariantCulture
    foreach ($line in ($read.Text -split "`r?`n")) {
        $parsed = [datetime]::MinValue
        if ($line -match '^newest agent log, changed \(utc\): (\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\s*$' -and [datetime]::TryParseExact($Matches[1], 'yyyy-MM-dd HH:mm:ss', $culture, [System.Globalization.DateTimeStyles]::None, [ref] $parsed)) { $changed = [datetime]::SpecifyKind($parsed, [System.DateTimeKind]::Utc) }
        elseif ($line -match '^newest agent log, last line starts: (\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})' -and [datetime]::TryParseExact($Matches[1], 'yyyy-MM-dd HH:mm:ss', $culture, [System.Globalization.DateTimeStyles]::None, [ref] $parsed)) { $last = $parsed }
    }
    if ($null -eq $changed -or $null -eq $last) { $answer.Why = "Whether the agent log is in local time or UTC cannot be told: $($read.Path) does not hold both the time the newest agent log was changed and the time of its last record."; return $answer }
    $minutes = ([datetime]::SpecifyKind($last, [System.DateTimeKind]::Utc) - $changed).TotalMinutes
    $rounded = [Math]::Round($minutes / 15) * 15
    if ([Math]::Abs($minutes - $rounded) -gt 2) { $answer.Why = "Whether the agent log is in local time or UTC cannot be told: its last record and the time its file was changed are $([Math]::Round($minutes, 1)) minutes apart ($($read.Path)), which is no time zone offset."; return $answer }
    $zone = $(if ($null -ne $Session.TimeZone) { $Session.TimeZone.Info })
    $zoneMinutes = $(if ($null -ne $zone) { $zone.GetUtcOffset($changed).TotalMinutes })
    if ($rounded -eq 0) {
        $answer.Mode = 'Utc'
        if ($null -eq $zoneMinutes) { $answer.Why = "The agent log's last record has the UTC time at which its file was changed ($($read.Path)). The Mac's time zone is not known here, so it is read as UTC." }
        elseif ($zoneMinutes -eq 0) { $answer.Why = "The Mac's time zone was at UTC when the package was collected, so the agent log reads the same as local time and as UTC, and this package does not show which of the two the agent writes. Records from a part of the year when the zone is not at UTC may be an hour out." }
        else { $answer.Why = "The agent log is in UTC: its last record has the UTC time at which its file was changed ($($read.Path))."; $answer.Settled = $true }
        return $answer
    }
    if ($null -ne $zoneMinutes -and $rounded -eq $zoneMinutes) {
        $answer.Mode = 'Local'
        $answer.Settled = $true
        $answer.Why = "The agent log is in the Mac's local time: its last record is $rounded minutes from the UTC time at which its file was changed, the offset of the Mac's time zone ($($read.Path))."
        return $answer
    }
    $answer.Why = "Whether the agent log is in local time or UTC cannot be told: its last record is $rounded minutes from the UTC time at which its file was changed ($($read.Path)), and that is $(if ($null -eq $zoneMinutes) { 'not UTC, while the Mac''s time zone is not known on this computer' } else { "neither UTC nor the offset of the Mac's time zone ($zoneMinutes minutes)" })."
    $answer
}

function Register-ITMacAgentSource {
    <#
    .SYNOPSIS
        Reads the agent logs of a Mac package and puts them into the session as the sources 'Agent:IntuneMDMDaemon' (the
        Mac's own, logs/agent) and 'Agent:IntuneMDMAgent' (the signed-in user's, logs/agent-user), so the flow engine
        reads them as it reads the IME logs (Get-ITSourceData, Get-ITSourceStatus, Find-ITPatternMatch).
    .DESCRIPTION
        The files of a source are read in the order of their names, which carry the time each was started
        ('IntuneMDMDaemon 2026-12-12--20-28-13-702.log'), so the records are in the order written. A file that cannot be
        read is in the source's Errors and the others are still read. A source without a file is registered as absent,
        with the collector's reason in Warnings, so asking for it is not an error. Done once for a session.
    .OUTPUTS
        An object with TimeMode (Get-ITMacAgentTimeMode) and Sources (the names registered).
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Changes the in-memory session only.')]
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Session)
    $done = $null
    if ($Session.Cache.TryGetValue('MacAgentSources', [ref] $done)) { return $done }
    $mode = Get-ITMacAgentTimeMode -Session $Session
    $zone = $(if ($null -ne $Session.TimeZone) { $Session.TimeZone.Info })
    $sets = @(
        @{ Name = 'Agent:IntuneMDMDaemon'; Folder = 'logs/agent/'; Leaf = '^(?:\d+-)?IntuneMDMDaemon.*\.log$'; Request = 'Agent log for the Mac' },
        @{ Name = 'Agent:IntuneMDMAgent'; Folder = 'logs/agent-user/'; Leaf = '^(?:\d+-)?IntuneMDMAgent.*\.log$'; Request = 'Agent log for the user' }
    )
    foreach ($set in $sets) {
        $source = Add-ITSessionSource -Session $Session -Record (New-ITSourceRecord -Name $set.Name -Kind 'Log' -Parser 'MacAgentLog' -Category 'Agent')
        $paths = [string[]]@(foreach ($path in $Session.MacFiles.Keys) { if ($path.StartsWith($set.Folder, [System.StringComparison]::Ordinal) -and $path.Substring($set.Folder.Length) -cmatch $set.Leaf) { $path } })
        [Array]::Sort($paths, [System.StringComparer]::Ordinal)
        $all = New-Object 'System.Collections.Generic.List[object]'
        $malformed = 0
        foreach ($path in $paths) {
            $display = "$($Session.MacPrefix)$path"
            $source.Files.Add($display)
            $read = Read-ITMacText -Session $Session -Path $path -MaxBytes 64MB
            if ($read.Error) { $source.Errors.Add("${display}: $($read.Error)"); continue }
            $parsed = Read-ITMacAgentLog -Text ([string]$read.Text) -TimeMode $mode.Mode -TimeZone $zone -Source $set.Name -SourceFile $display -EventIdPrefix "$($set.Name)|$($path.Substring($set.Folder.Length))"
            if ($parsed.Error) { $source.Errors.Add("${display}: $($parsed.Error)") }
            foreach ($text in $parsed.Warnings) { Add-ITSourceWarning -Source $source -Text "${display}: $text" }
            $malformed += $parsed.Malformed
            $all.AddRange([object[]]$parsed.Events)
        }
        $records = $all.ToArray()
        if ($paths.Count -gt 0) {
            $source.Present = $true
            $source.Parsed = $true
            $source.Records = $records.Count
            $source.Malformed = $malformed
            Set-ITSourcePeriod -Source $source -Events $records
            if (-not $mode.Settled -or $mode.Mode -eq 'Unknown') { Add-ITSourceWarning -Source $source -Text $mode.Why }
        }
        else {
            $why = "The package has no $($Session.MacPrefix)$($set.Folder)."
            foreach ($item in @($Session.MacCollection.Items)) { if ($item.Request -ceq $set.Request -and $item.Outcome -and $item.Outcome -cne 'Collected') { $why = "The collector has no agent log from there ($($item.Outcome)): $($item.Reason)" } }
            Add-ITSourceWarning -Source $source -Text $why
        }
        $Session.Cache[$source.Key] = $records
    }
    $done = [pscustomobject]@{ TimeMode = $mode; Sources = [string[]]@($sets | ForEach-Object { $_.Name }) }
    $Session.Cache['MacAgentSources'] = $done
    $done
}
