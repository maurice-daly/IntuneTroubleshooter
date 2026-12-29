function ConvertFrom-ITRegionalTime {
    <#
    .SYNOPSIS
        Reads a date and time written in the device's regional format (day or month first, 24-hour or AM/PM), choosing
        the reading nearest to a reference time. Returns nothing when no reading is within 14 hours of it.
    .DESCRIPTION
        IME messages and some registry values write dates in the device's format (trap regional-dates): '11/09/2026
        12:48:21' is 9 November or 11 September. The reference is the time of the record that carries the value, which
        is at most a time zone (14 hours) away, so at most one reading fits unless day and month are equal.
    #>
    [CmdletBinding()]
    param([AllowNull()][string] $Text, [AllowNull()] $Near)
    if (-not $Text -or $null -eq $Near) { return $null }
    $culture = [Globalization.CultureInfo]::InvariantCulture
    $styles = [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal
    $best = $null
    $bestGap = [double]::MaxValue
    foreach ($format in 'M/d/yyyy H:mm:ss', 'd/M/yyyy H:mm:ss', 'M/d/yyyy h:mm:ss tt', 'd/M/yyyy h:mm:ss tt', 'yyyy-MM-dd HH:mm:ss', 'd.M.yyyy H:mm:ss') {
        $value = [datetime]::MinValue
        if (-not [datetime]::TryParseExact($Text.Trim(), $format, $culture, $styles, [ref] $value)) { continue }
        $gap = [Math]::Abs(($value - [datetime]$Near).TotalHours)
        if ($gap -lt $bestGap) { $best = $value; $bestGap = $gap }
    }
    if ($bestGap -gt 14) { return $null }
    [datetime]::SpecifyKind($best, [DateTimeKind]::Utc)
}

function Set-ITImeClockCorrection {
    <#
    .SYNOPSIS
        Finds whether the IME agent's logs were written in another time zone than the one Windows used, and corrects the
        times of their matches so that they can be ordered with event logs.
    .DESCRIPTION
        The IME agent keeps the time zone it started with: on new devices it logged in UTC-8 for hours after Windows
        moved to UTC+0, and after an agent restart the zone can change inside one log (trap ime-zone-switch). Event logs
        are in UTC and are not affected.

        Anchors are records that carry a true UTC time next to the agent's local time:
        - device preparation records (apdp.provider, apdp.provider.report, apdp.orchestrator, apdp.telemetry) carry the
          provider's UTC start and duration: the record is written at start + duration;
        - the registry value LastUpdatedTimeUtc of a Win32 app is written with the app's last state record in AppWorkload
          (w32.exec.state, w32.dl.state).
        The offset of an anchor is the record time minus the true time, rounded to 15 minutes; an anchor whose rest is
        over 2 minutes is not used, nor is one more than 26 hours off (no two time zones are further apart: its start or
        duration is not what it is taken for), which Limits then says. A record of an agent log is corrected by the
        offset of the nearest anchor in time, when that offset is not 0. Without anchors nothing is corrected and nothing
        is assumed.

        The corrected matches keep their record, and their TimeBasis says 'Corrected'. A limitation is added for each
        offset found.
    .OUTPUTS
        An object with Anchors (count), Offsets (minutes found, ordered) and Corrected (records).
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Changes in-memory match objects only.')]
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Index, [Parameter(Mandatory)] $Context)
    $agentSources = 'IME:IntuneManagementExtension', 'IME:AppWorkload', 'IME:AppActionProcessor', 'IME:HealthScripts', 'IME:Sensor', 'IME:Win32AppInventory', 'IME:DeviceHealthMonitoring', 'IME:ClientCertCheck', 'IME:ClientHealth', 'IME:NotificationInfraLogs'
    $anchors = [System.Collections.Generic.List[object]]::new()
    $quarter = [TimeSpan]::FromMinutes(15).Ticks

    foreach ($id in 'apdp.provider', 'apdp.provider.report', 'apdp.orchestrator', 'apdp.telemetry') {
        foreach ($match in (Get-ITPatternMatchList -Index $Index -PatternId $id)) {
            if ($null -eq $match.TimeUtc -or $agentSources -notcontains $match.Source) { continue }
            try {
                $start = ConvertFrom-ITRegionalTime -Text $match.Captures['utcStart'] -Near $match.TimeUtc
                if ($null -eq $start) { continue }
                $duration = [TimeSpan]::Zero
                $durationText = $match.Captures['duration']
                if ($durationText -and -not [TimeSpan]::TryParse($durationText, [Globalization.CultureInfo]::InvariantCulture, [ref] $duration)) { continue }
                $actual = $start + $duration
                $anchors.Add([pscustomobject]@{ TimeUtc = $match.TimeUtc; Delta = ($match.TimeUtc - $actual).Ticks; Kind = $id })
            }
            catch { $Context.Limits.Add("A device preparation record could not be read as a time anchor: $(Format-ITFoundValue $_.Exception.GetBaseException().Message 200)") }
        }
    }

    # Win32 registry times against the app's last state record in AppWorkload.
    $lastState = @{}
    foreach ($id in 'w32.exec.state', 'w32.dl.state') {
        foreach ($match in (Get-ITPatternMatchList -Index $Index -PatternId $id)) {
            $appId = [string]$match.Captures['appId']
            if (-not $appId -or $null -eq $match.TimeUtc) { continue }
            $key = $appId.ToLowerInvariant()
            $known = $lastState[$key]
            if ($null -eq $known -or $match.Order -gt $known.Order) { $lastState[$key] = $match }
        }
    }
    foreach ($match in (Get-ITPatternMatchList -Index $Index -PatternId 'reg.w32.lastupdated')) {
        $appId = [string]$match.Captures['appId']
        if (-not $appId) { continue }
        $state = $lastState[$appId.ToLowerInvariant()]
        if ($null -eq $state) { continue }
        $written = ConvertFrom-ITRegionalTime -Text $match.Captures['time'] -Near $state.TimeUtc
        if ($null -eq $written) { continue }
        $anchors.Add([pscustomobject]@{ TimeUtc = $state.TimeUtc; Delta = ($state.TimeUtc - $written).Ticks; Kind = 'reg.w32.lastupdated' })
    }

    $usable = [System.Collections.Generic.List[object]]::new()
    # Two time zones are at most 26 hours apart (UTC-12 and UTC+14). An anchor further off than that is not a time zone:
    # its start or duration is not what this module takes it for (a duration of '30' reads as 30 days), and correcting
    # by it would move the agent's records by days. It is not used, and Limits says so.
    $zoneLimit = [TimeSpan]::FromHours(26).Ticks
    $beyond = 0
    foreach ($anchor in $anchors) {
        $rounded = [long][Math]::Round($anchor.Delta / $quarter) * $quarter
        if ([Math]::Abs($anchor.Delta - $rounded) -gt [TimeSpan]::FromMinutes(2).Ticks) { continue }
        if ([Math]::Abs($rounded) -gt $zoneLimit) { $beyond++; continue }
        $usable.Add([pscustomobject]@{ TimeUtc = $anchor.TimeUtc; Offset = $rounded; Kind = $anchor.Kind })
    }
    if ($beyond -gt 0) { $Context.Limits.Add("$beyond record(s) that carry a true time are more than 26 hours from the time the IME agent wrote for them, which no time zone explains. They were not used to correct the times of the agent's logs.") }
    $offsets = @($usable | ForEach-Object { [int]([TimeSpan]$_.Offset).TotalMinutes } | Sort-Object -Unique)
    $corrected = 0
    if ($usable.Count -gt 0 -and @($offsets | Where-Object { $_ -ne 0 }).Count -gt 0) {
        $anchorArray = $usable.ToArray()
        $anchorTicks = [long[]]@(foreach ($anchor in $anchorArray) { $anchor.TimeUtc.Ticks })
        [Array]::Sort([Array]$anchorTicks, [Array]$anchorArray)
        $lastTick = [datetime]::MaxValue.Ticks
        foreach ($id in @($Index.Matches.Keys)) {
            foreach ($match in $Index.Matches[$id]) {
                if ($null -eq $match.TimeUtc -or $agentSources -notcontains $match.Source) { continue }
                if ($match.TimeBasis -eq 'Corrected') { continue }
                $ticks = $match.TimeUtc.Ticks
                $position = [Array]::BinarySearch($anchorTicks, $ticks)
                if ($position -lt 0) { $position = -bnot $position }
                $nearest = $null
                $gap = [long]::MaxValue
                foreach ($candidate in ($position - 1), $position) {
                    if ($candidate -lt 0 -or $candidate -ge $anchorTicks.Count) { continue }
                    $distance = [Math]::Abs($anchorTicks[$candidate] - $ticks)
                    if ($distance -lt $gap) { $gap = $distance; $nearest = $anchorArray[$candidate] }
                }
                if ($null -eq $nearest -or $nearest.Offset -eq 0) { continue }
                # A record dated at the edge of what a date can hold (year 1 or 9999 in a log line) cannot be moved:
                # it stays as written. AddTicks would throw, with some records corrected and the others not.
                $shifted = $ticks - $nearest.Offset
                if ($shifted -lt 0 -or $shifted -gt $lastTick) { continue }
                $match.TimeUtc = $match.TimeUtc.AddTicks(-$nearest.Offset)
                $match.Order = $match.Order - $nearest.Offset
                $match.SortKey = [decimal]$match.Order * 1000000000 + $match.SourceRank * 10000000 + $match.Seq
                $match.TimeBasis = 'Corrected'
                $corrected++
            }
        }
        foreach ($minutes in $offsets) {
            if ($minutes -eq 0) { continue }
            $count = @($usable | Where-Object { [int]([TimeSpan]$_.Offset).TotalMinutes -eq $minutes }).Count
            $hours = [Math]::Round($minutes / 60.0, 2)
            $Context.Limits.Add("The IME agent's logs were written $([Math]::Abs($hours).ToString([Globalization.CultureInfo]::InvariantCulture)) hours $(if ($minutes -gt 0) { 'ahead of' } else { 'behind' }) the device's time zone for part of the time ($count records carrying a true time show it; trap ime-zone-switch). Their times are corrected to UTC by the nearest such record, so that they can be ordered with event logs.")
        }
    }
    [pscustomobject]@{ Anchors = $usable.Count; Offsets = [int[]]$offsets; Corrected = $corrected }
}
