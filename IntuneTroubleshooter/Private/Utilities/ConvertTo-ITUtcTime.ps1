# The names of Data/TimeZones.json (Get-ITTimeZoneName), read on first use.
$script:ITTimeZoneNames = $null

function Get-ITTimeZoneName {
    <#
    .SYNOPSIS
        The IANA time zone names (a Mac's, such as 'Europe/Dublin') and the Windows time zone of each, from
        Data/TimeZones.json, read once per module load.
    .DESCRIPTION
        Throws when the file cannot be read, with the file's name and the reason.
    .OUTPUTS
        An object with Windows (name -> Windows ID, without regard to case) and Different (the names whose Windows zone in the Unicode
        list has another clock, so that no Windows zone is given for them).
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseLiteralInitializerForHashtable', '', Justification = 'Names are compared without regard to case on purpose, with an explicit comparer.')]
    [CmdletBinding()]
    param()
    if ($null -ne $script:ITTimeZoneNames) { return $script:ITTimeZoneNames }
    $path = Join-Path -Path $script:ModuleRoot -ChildPath 'Data/TimeZones.json'
    try { $data = ConvertFrom-ITJson -Text ([System.IO.File]::ReadAllText($path)) }
    catch { throw "Data/TimeZones.json could not be read: $(Format-ITFoundValue $_.Exception.GetBaseException().Message 300)" }
    $schema = Get-ITPropertyValue $data 'schemaVersion'
    if ($schema -ne 1) { throw "Data/TimeZones.json has schemaVersion '$(Format-ITFoundValue $schema)', which this version of the module does not read." }
    $zones = Get-ITPropertyValue $data 'zones'
    if ($null -eq $zones) { throw 'Data/TimeZones.json has no zones.' }
    $windows = New-Object System.Collections.Hashtable ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($property in $zones.PSObject.Properties) { foreach ($name in $property.Value) { $windows[[string]$name] = [string]$property.Name } }
    $script:ITTimeZoneNames = [pscustomobject]@{ Windows = $windows; Different = [string[]]@(Get-ITPropertyList $data 'different') }
    $script:ITTimeZoneNames
}

function Find-ITSystemTimeZone {
    <#
    .SYNOPSIS
        The time zone this computer knows by an ID. Throws when it knows none, as .NET does.
    #>
    [CmdletBinding()]
    [OutputType([System.TimeZoneInfo])]
    param([Parameter(Mandatory)][string] $Id)
    [System.TimeZoneInfo]::FindSystemTimeZoneById($Id)
}

function Get-ITTimeZone {
    <#
    .SYNOPSIS
        Finds a time zone by its ID: a Windows one, such as 'GMT Standard Time', or an IANA one, as a Mac names it, such as
        'Europe/Dublin'. Returns nothing when the ID is unknown here; -Reason then says why.
    .DESCRIPTION
        Windows knows its own names only, and Windows PowerShell 5.1 has no way to translate the others. So on Windows a name
        with a slash is translated with Data/TimeZones.json, in PowerShell 7 too: it could translate them itself, from the
        same Unicode list, but would then also give the few zones of that list whose clock is another one, and the two
        editions would differ. On other systems, which have the IANA data, the system's own zone is used. A name without a
        slash (a Windows name, or 'UTC') is looked for on the system first.
    .PARAMETER Reason
        A reference to a variable that gets the reason in words when nothing is returned.
    .NOTES
        The rules, including daylight saving, come from the analysis computer's copy of the time zone data for that zone,
        not from the analysis computer's own zone.
    #>
    [CmdletBinding()]
    [OutputType([System.TimeZoneInfo])]
    param([AllowNull()][AllowEmptyString()][string] $Id, [ref] $Reason)
    if ([string]::IsNullOrWhiteSpace($Id)) { return }
    $name = $Id.Trim()
    $why = $null
    # An ID this computer does not know is an expected outcome: nothing is returned, and the caller says so in the
    # result (Resolve-ITDeviceTimeZone and Get-ITMacCollection add a limitation that names the ID).
    if (-not ($name.Contains('/') -and (Test-ITWindowsHost))) {
        try { return (Find-ITSystemTimeZone -Id $name) }
        catch { $why = Format-ITFoundValue $_.Exception.GetBaseException().Message 300 }
    }
    try {
        $names = Get-ITTimeZoneName
        $windowsId = $names.Windows[$name]
        if ($windowsId) { return (Find-ITSystemTimeZone -Id $windowsId) }
        if ($names.Different -contains $name) { $why = 'Windows has no time zone with the same clock.' }
        elseif (-not $why) { $why = 'Windows has no time zone for this name.' }
    }
    catch { $why = Format-ITFoundValue $_.Exception.GetBaseException().Message 300 }
    Write-Verbose "Time zone '$name' is not known on this computer: $why"
    if ($null -ne $Reason) { $Reason.Value = $why }
}

function Add-ITTimeSpan {
    <#
    .SYNOPSIS
        A time moved by a number of minutes (negative: earlier), never outside what a date can hold.
    .DESCRIPTION
        For the edge of a window a time is compared with. AddMinutes throws for a time in year 1 or 9999, which a package
        can hold, and one such time then cost everything made beside it. Here the edge is the first or the last moment of
        the calendar instead. Not for the time of a record: a record moved out of the calendar has no time.
    #>
    [CmdletBinding()]
    [OutputType([datetime])]
    param([Parameter(Mandatory)][datetime] $Time, [Parameter(Mandatory)][double] $Minutes)
    if ($Minutes -ge ([datetime]::MaxValue - $Time).TotalMinutes) { return [datetime]::SpecifyKind([datetime]::MaxValue, $Time.Kind) }
    if ($Minutes -le ([datetime]::MinValue - $Time).TotalMinutes) { return [datetime]::SpecifyKind([datetime]::MinValue, $Time.Kind) }
    $Time.AddMinutes($Minutes)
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
