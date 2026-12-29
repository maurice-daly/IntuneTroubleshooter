function Add-ITMacAdministratorRun {
    <#
    .SYNOPSIS
        Adds what Intune was running when each unexpected administrator of a Mac was made: Running and WhenText of the
        member, and the cause of its finding.
    .DESCRIPTION
        This runs after the flows, and before the fact findings join the others (Merge-ITFactFinding). As on Windows
        (Get-ITLocalAdministratorFinding), Running holds only an app that was installing or a script that was executing
        at that moment, not one the agent was checking or downloading, and it is a link by time only, so the cause is
        Possible.

        When nothing is found, the member and the finding say how much that means (running in AdministratorsMac.json):
        nothing was running according to the log, or it is not known, because the log starts later or ends earlier, because the apps and
        scripts were not both followed, or because the log's clock is not certain for that time of the year. In that last
        case nothing is linked either: an hour off would name the wrong app.
    .PARAMETER Followed
        Whether the apps and the shell scripts were both followed and evaluated. With one of them, a run that is found
        still counts, and finding none proves nothing.
    .PARAMETER Coverage
        The coverage of the agent's own log (Get-ITMacSourceCoverage), for the times of its first and last record.
    .PARAMETER TimeMode
        Whether the log is in local time or UTC, and whether the package shows it (Get-ITMacAgentTimeMode).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] $Administrators,
        [AllowNull()][AllowEmptyCollection()][object[]] $Instance,
        [bool] $Followed,
        [AllowNull()] $Coverage,
        [AllowNull()] $TimeMode,
        [AllowNull()][System.TimeZoneInfo] $TimeZone
    )
    $catalog = Get-ITFactCatalog -Name AdministratorsMac
    $culture = [System.Globalization.CultureInfo]::InvariantCulture
    $stamp = { param($At) $At.ToString('yyyy-MM-dd HH:mm:ss', $culture) }
    $present = $null -ne $Coverage -and $Coverage.Present
    foreach ($member in $Administrators.Members) {
        if ($member.Assessment -cne 'Unexpected' -or $member.CreatedUtc -isnot [datetime]) { continue }
        $created = $member.CreatedUtc
        # Read as UTC because the zone was at UTC when the package was made: a time from the other half of the year may be an hour out.
        $sure = $null -ne $TimeMode -and ($TimeMode.Settled -or ($TimeMode.Mode -ceq 'Utc' -and $null -ne $TimeZone -and $TimeZone.GetUtcOffset($created) -eq [timespan]::Zero))
        $running = [object[]]@(if ($sure) { Get-ITRunningAt -Instances $Instance -Patterns $catalog.runs -FromUtc $created -ToUtc $created })
        $said = $null
        $cause = $null
        if ($running.Count) {
            $member.Running = $running
            $cause = Get-ITRunningCause -Running $running -Kinds $catalog.runKinds -Verb 'created'
        }
        elseif (-not $Followed -or -not $present) { $said = [string]$catalog.running.notRead }
        elseif ($Coverage.FirstUtc -isnot [datetime] -or $Coverage.LastUtc -isnot [datetime]) { $said = [string]$catalog.running.$(if ($sure) { 'notRead' } else { 'clock' }) }
        # A log that starts or ends more than a day away does not reach that time, whatever its clock.
        elseif (-not $sure -and ($Coverage.FirstUtc - $created).TotalDays -le 1 -and ($created - $Coverage.LastUtc).TotalDays -le 1) { $said = [string]$catalog.running.clock }
        elseif ($Coverage.FirstUtc -gt $created) { $said = ([string]$catalog.running.before).Replace('{first}', (& $stamp $Coverage.FirstUtc)) }
        elseif ($Coverage.LastUtc -lt $created) { $said = ([string]$catalog.running.after).Replace('{last}', (& $stamp $Coverage.LastUtc)) }
        else { $said = [string]$catalog.running.none }
        if ($said) { $member.WhenText = "$($member.WhenText) $said" }
        foreach ($finding in $Administrators.Findings) {
            if ([string]$finding.InstanceKey -cne [string]$member.Sid) { continue }
            if ($cause) { $finding.Cause = $cause; $finding.CauseConfidence = [string]$catalog.finding.causeConfidence }
            if ($said) { $finding.Summary = "$($finding.Summary) $said" }
        }
    }
}
