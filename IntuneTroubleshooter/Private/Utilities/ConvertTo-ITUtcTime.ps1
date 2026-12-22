function Get-ITTimeZone {
    <#
    .SYNOPSIS
        Finds a Windows time zone by its ID, such as 'GMT Standard Time'. Returns nothing when the ID is unknown here.
    .NOTES
        The rules, including daylight saving, come from the analysis computer's copy of the Windows time zone data for
        that zone, not from the analysis computer's own zone.
    #>
    [CmdletBinding()]
    [OutputType([System.TimeZoneInfo])]
    param([AllowEmptyString()][string] $Id)
    if ([string]::IsNullOrWhiteSpace($Id)) { return }
    try { [System.TimeZoneInfo]::FindSystemTimeZoneById($Id.Trim()) }
    catch { Write-Verbose "Time zone '$Id' is not known on this computer." }
}

function ConvertTo-ITUtcTime {
    <#
    .SYNOPSIS
        Converts a device-local time to UTC with the device's time zone, and says how reliable the result is.
    .DESCRIPTION
        Returns an object with Utc and TimeBasis:
        - DeviceTimeZone: converted with the zone's rules for that date, including daylight saving.
        - Ambiguous: the local time occurs twice, or never, at a daylight saving change. Converted with the standard
          offset, so it may be one hour out.
        - Unknown: no time zone, so Utc is empty.
        With -BiasMinutes, the record carried its own offset (UTC = local + bias, the Windows convention), and the
        basis is Utc.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][datetime] $LocalTime,
        [System.TimeZoneInfo] $TimeZone,
        [Nullable[int]] $BiasMinutes
    )
    $local = [datetime]::SpecifyKind($LocalTime, [System.DateTimeKind]::Unspecified)
    if ($null -ne $BiasMinutes) {
        return [pscustomobject]@{ Utc = [datetime]::SpecifyKind($local.AddMinutes($BiasMinutes), [System.DateTimeKind]::Utc); TimeBasis = 'Utc' }
    }
    if ($null -eq $TimeZone) { return [pscustomobject]@{ Utc = $null; TimeBasis = 'Unknown' } }
    if ($TimeZone.IsAmbiguousTime($local) -or $TimeZone.IsInvalidTime($local)) {
        return [pscustomobject]@{ Utc = [datetime]::SpecifyKind($local - $TimeZone.BaseUtcOffset, [System.DateTimeKind]::Utc); TimeBasis = 'Ambiguous' }
    }
    [pscustomobject]@{ Utc = [System.TimeZoneInfo]::ConvertTimeToUtc($local, $TimeZone); TimeBasis = 'DeviceTimeZone' }
}
