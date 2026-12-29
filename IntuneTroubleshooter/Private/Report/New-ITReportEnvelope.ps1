function New-ITReportEnvelope {
    <#
    .SYNOPSIS
        The data the report page reads: the analysis result with what the page needs around it, as compact JSON.
    .DESCRIPTION
        The envelope (ReportSchema 0.1.0, docs/adr/0011-html-report.md) holds, in this order: ReportSchema, Generator
        (module name and version with its prerelease label), GeneratedUtc, Redacted (true for a copy made with -Redact),
        TimeZone (Get-ITReportTimeZone, covering every time in the result from a day before the earliest to a day after
        the latest, the collection time and the generation time), VersionCheck (Get-ITVersionCheck), Project (name,
        author, address) and Result.

        The result is written once with ConvertTo-ITAnalysisJson, which escapes '<', '>', '&' and the apostrophe, so no
        string in it can end the script element the page keeps it in. The same JSON gives the range of times; the
        envelope's other parts are written by the same writer and the result's JSON is put in as its last value.
    .OUTPUTS
        An object with Json (the envelope as compact JSON), TimeZone and VersionCheck (as put in), and ProjectJson (the
        part about the module itself, which the check of a redacted report leaves out).
    .PARAMETER Redacted
        The result is the copy from Protect-ITAnalysisResult. The page then says that the report is redacted.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Makes an object only.')]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] $Result,
        [Parameter(Mandatory)][System.Collections.IDictionary] $VersionCheck,
        [datetime] $GeneratedUtc = [datetime]::UtcNow,
        [switch] $Redacted
    )
    $GeneratedUtc = [datetime]::SpecifyKind($GeneratedUtc, [DateTimeKind]::Utc)
    $resultJson = ConvertTo-ITAnalysisJson -InputObject $Result -Compress

    $range = Get-ITReportTimeRange -Json $resultJson
    $earliest = $GeneratedUtc
    $latest = $GeneratedUtc
    $package = Get-ITPropertyValue $Result 'Package'
    $times = @($range.EarliestUtc, $range.LatestUtc, (ConvertFrom-ITReportTime (Get-ITPropertyValue $package 'CollectedAtUtc')), (ConvertFrom-ITReportTime $VersionCheck['CheckedUtc']), (ConvertFrom-ITReportTime $VersionCheck['LatestPublishedUtc']))
    foreach ($time in $times) {
        if ($time -isnot [datetime]) { continue }
        if ($time -lt $earliest) { $earliest = $time }
        if ($time -gt $latest) { $latest = $time }
    }
    # A day either side, without going past what DateTime holds (a broken record can hold its first or last day).
    $earliest = $(if ($earliest.Ticks -gt [TimeSpan]::TicksPerDay) { $earliest.AddDays(-1) } else { $earliest })
    $latest = $(if ($latest.Ticks -lt [datetime]::MaxValue.Ticks - [TimeSpan]::TicksPerDay) { $latest.AddDays(1) } else { $latest })
    $zoneId = Get-ITPropertyValue $package 'TimeZone'
    $zone = Get-ITReportTimeZone -Id $(if ($null -ne $zoneId) { [string]$zoneId }) -FromUtc $earliest -ToUtc $latest

    $envelope = [ordered]@{
        ReportSchema = '0.1.0'
        Generator    = [ordered]@{ Name = 'IntuneTroubleshooter'; Version = (Get-ITModuleVersionText) }
        GeneratedUtc = $GeneratedUtc
        Redacted     = [bool]$Redacted
        TimeZone     = $zone
        VersionCheck = $VersionCheck
        Project      = [ordered]@{ Name = 'IntuneTroubleshooter'; Author = 'Maurice Daly'; Url = 'https://github.com/maurice-daly/IntuneTroubleshooter' }
        Result       = $null
    }
    $head = ConvertTo-ITAnalysisJson -InputObject $envelope -Compress
    $tail = ',"Result":null}'
    if (-not $head.EndsWith($tail, [StringComparison]::Ordinal)) { throw "The report data could not be put together: the envelope did not end with Result ('$(Format-ITFoundValue $head.Substring([Math]::Max(0, $head.Length - 40)))')." }
    [pscustomobject]@{
        ProjectJson  = '"Project":' + (ConvertTo-ITAnalysisJson -InputObject $envelope['Project'] -Compress)
        Json         = $head.Substring(0, $head.Length - $tail.Length) + ',"Result":' + $resultJson + '}'
        TimeZone     = $zone
        VersionCheck = $VersionCheck
    }
}
