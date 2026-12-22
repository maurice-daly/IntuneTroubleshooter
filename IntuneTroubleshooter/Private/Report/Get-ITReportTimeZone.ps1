function Get-ITReportTimeRange {
    <#
    .SYNOPSIS
        The earliest and latest UTC time in a result written as JSON, so the time zone offsets cover every time the page
        can show.
    .DESCRIPTION
        ConvertTo-ITAnalysisJson writes every DateTime as an ISO 8601 UTC string ('o', ending in Z), so the times a
        result holds are the strings of that form in its JSON, wherever they are (coverage, timeline, findings, facts).
        Reading them from the text finds them all, and gives the same range for a result object and for the JSON saved
        from it. A string that only looks like a time (out-of-range month, for example) is passed over. Strings from logs
        in the same form widen the range, which does no harm.
    .OUTPUTS
        An object with EarliestUtc and LatestUtc (UTC DateTime values, or empty when the text holds no time) and Count.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyString()][string] $Json)
    $matched = [regex]::Matches($Json, '"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,7})?Z)"')
    $texts = [string[]]@(foreach ($match in $matched) { $match.Groups[1].Value })
    $range = [pscustomobject]@{ EarliestUtc = $null; LatestUtc = $null; Count = $texts.Count }
    if ($texts.Count -eq 0) { return $range }
    # The form has a fixed layout with a four-digit year, so ordinal order is time order (to within a second).
    [Array]::Sort($texts, [System.StringComparer]::Ordinal)
    for ($index = 0; $index -lt $texts.Count -and $null -eq $range.EarliestUtc; $index++) { $range.EarliestUtc = ConvertFrom-ITReportTime $texts[$index] }
    for ($index = $texts.Count - 1; $index -ge 0 -and $null -eq $range.LatestUtc; $index--) { $range.LatestUtc = ConvertFrom-ITReportTime $texts[$index] }
    $range
}

function ConvertFrom-ITReportTime {
    <#
    .SYNOPSIS
        A time from a result, as a UTC DateTime: a DateTime (local times converted, unspecified ones taken as UTC, as
        the JSON writer takes them) or an ISO 8601 UTC string as the writer writes it. Anything else gives nothing.
    #>
    [CmdletBinding()]
    [OutputType([datetime])]
    param([AllowNull()] $Value)
    if ($null -eq $Value) { return }
    if ($Value -is [datetime]) {
        if ($Value.Kind -eq [DateTimeKind]::Local) { return $Value.ToUniversalTime() }
        return [datetime]::SpecifyKind($Value, [DateTimeKind]::Utc)
    }
    if ($Value -isnot [string]) { return }
    $parsed = [datetime]::MinValue
    $styles = [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal
    $formats = [string[]]@('yyyy-MM-ddTHH:mm:ss.FFFFFFFZ', 'yyyy-MM-ddTHH:mm:ssZ')
    if ([datetime]::TryParseExact($Value, $formats, [Globalization.CultureInfo]::InvariantCulture, $styles, [ref] $parsed)) {
        return [datetime]::SpecifyKind($parsed, [DateTimeKind]::Utc)
    }
}

function Get-ITReportTimeZone {
    <#
    .SYNOPSIS
        The device's time zone for the report page: its name on this computer, and every change of its offset from UTC
        between two times, to the minute.
    .DESCRIPTION
        The page converts each UTC time to device time with the last entry of Offsets whose FromUtc is at or before it;
        the first entry has FromUtc empty and holds the offset before the first change. The zone is found by its ID with
        TimeZoneInfo.FindSystemTimeZoneById on this computer, as the analysis found it (Get-ITTimeZone), so the page
        uses the same rules as the analysis did.

        The changes are found from TimeZoneInfo.GetUtcOffset, the call the analysis converts with: the offset is read
        once a day through the period, and where two readings differ, the minute the new offset starts is found by
        halving; the next reading is a day after that minute. A change and its reversal within one day would be missed;
        no Windows time zone has them. The period is limited to 1900 to 2100: a time outside it (a broken record) uses
        the offset at the nearest end, and two centuries take about a second.

        When the ID is empty or not known here, Known is false, Offsets is empty and Reason says why: the page then shows
        UTC only.
    .OUTPUTS
        An ordered dictionary: Id, DisplayName, Known, Reason, Offsets (each FromUtc and OffsetMinutes).
    #>
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param(
        [AllowNull()][AllowEmptyString()][string] $Id,
        [Parameter(Mandatory)][datetime] $FromUtc,
        [Parameter(Mandatory)][datetime] $ToUtc
    )
    $zone = [ordered]@{ Id = $(if ([string]::IsNullOrWhiteSpace($Id)) { $null } else { $Id }); DisplayName = $null; Known = $false; Reason = $null; Offsets = @() }
    if ($null -eq $zone.Id) {
        $zone.Reason = 'The analysis did not find the device''s time zone (see Limits), so times are shown in UTC only.'
        return $zone
    }
    $info = $null
    try { $info = [System.TimeZoneInfo]::FindSystemTimeZoneById($Id.Trim()) }
    catch {
        $zone.Reason = "The time zone '$(Format-ITFoundValue $Id)' is not known on this computer, so times are shown in UTC only: $(Format-ITFoundValue $_.Exception.GetBaseException().Message 300)"
        return $zone
    }
    $zone.DisplayName = $info.DisplayName

    $lowest = [datetime]::new(1900, 1, 1, 0, 0, 0, [DateTimeKind]::Utc)
    $highest = [datetime]::new(2100, 1, 1, 0, 0, 0, [DateTimeKind]::Utc)
    $from = [datetime]::SpecifyKind($FromUtc, [DateTimeKind]::Utc)
    $to = [datetime]::SpecifyKind($ToUtc, [DateTimeKind]::Utc)
    if ($from -gt $to) { $swap = $from; $from = $to; $to = $swap }
    if ($from -lt $lowest) { $from = $lowest }
    if ($from -gt $highest) { $from = $highest }
    if ($to -gt $highest) { $to = $highest }
    if ($to -lt $from) { $to = $from }
    # Midnight UTC, so every point read below is on a whole minute.
    $from = $from.Date
    $day = [TimeSpan]::FromDays(1)

    $offsets = [System.Collections.Generic.List[object]]::new()
    $current = [int]$info.GetUtcOffset($from).TotalMinutes
    $offsets.Add([ordered]@{ FromUtc = $null; OffsetMinutes = $current })
    $point = $from
    while ($point -lt $to) {
        $next = $point + $day
        $offset = [int]$info.GetUtcOffset($next).TotalMinutes
        if ($offset -ne $current) {
            # The offset changed within this day: find the first minute with the new offset.
            $low = $point
            $high = $next
            while (($high - $low).TotalMinutes -gt 1) {
                $middle = $low.AddMinutes([Math]::Floor(($high - $low).TotalMinutes / 2))
                if ([int]$info.GetUtcOffset($middle).TotalMinutes -eq $current) { $low = $middle } else { $high = $middle }
            }
            $current = [int]$info.GetUtcOffset($high).TotalMinutes
            $offsets.Add([ordered]@{ FromUtc = $high; OffsetMinutes = $current })
            # Go on from the change, so a second change within the same day is found too.
            $point = $high
            continue
        }
        $point = $next
    }
    $zone.Known = $true
    $zone.Offsets = $offsets.ToArray()
    $zone
}
