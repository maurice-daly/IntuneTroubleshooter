function Get-ITLocalAdministratorFinding {
    <#
    .SYNOPSIS
        Places every local administrator beside Windows setup (before, during or after it) and beside what Intune ran at that
        time, and makes one fact finding for each unexpected one.
    .DESCRIPTION
        This runs after the flows, which is why it is not made with the other facts (Get-ITFactSet): only then are the setup
        phases (Get-ITSetupPhase) and the runs of apps and scripts known. It fills When, WhenText and Running of
        Facts.LocalAdministrators.Members, and Setup (Finished, InProgress or Unknown).

        That something ran when the account was made is a link by time only, so the cause is Possible. That the account is a
        member is Confirmed; that it is not the LAPS account is as sure as the LAPS policy makes it, so the finding is High
        confidence when the LAPS account was recognised by a name pattern.

        Severity: High when the account is enabled or that is not known, Low when it is disabled. The account and its
        assessment are in amber in the report whatever the severity (owner decision of 23 December 2026).
    .OUTPUTS
        Fact findings, as Facts.Findings holds them. InstanceKey is the account's SID.
    #>
    [CmdletBinding()]
    param([AllowNull()] $Administrators, [AllowNull()] $Setup, [AllowEmptyCollection()][object[]] $Instances = @())
    if ($null -eq $Administrators -or [string](Get-ITPropertyValue $Administrators 'Evidence') -notin 'Read', 'Partial') { return }
    $catalog = Get-ITFactCatalog -Name LocalAdministrators
    $rule = $catalog.finding
    $culture = [Globalization.CultureInfo]::InvariantCulture
    $clock = { param([datetime] $Time) $Time.ToString('yyyy-MM-dd HH:mm:ss', $culture) + ' UTC' }

    $start = Get-ITPropertyValue $Setup 'StartUtc'
    $end = Get-ITPropertyValue $Setup 'EndUtc'
    $phases = @(foreach ($phase in (Get-ITPropertyList $Setup 'Phases')) { if ($null -ne $phase) { $phase } })
    $unfinished = @($phases | Where-Object { $_.State -eq 'inProgress' }).Count -gt 0
    # A setup without an end in the log long ago is not one in progress: Windows writes no end when a user closes the page.
    $captured = $Administrators.CapturedUtc
    $recent = $start -is [datetime] -and $captured -is [datetime] -and ($captured - $start).TotalHours -lt 24
    $Administrators.Setup = $(if ($end -is [datetime]) { 'Finished' } elseif ($unfinished -and $recent) { 'InProgress' } else { 'Unknown' })

    $number = 0
    foreach ($member in $Administrators.Members) {
        $time = $(if ($member.CreatedUtc -is [datetime]) { $member.CreatedUtc } elseif ($member.AddedUtc -is [datetime]) { $member.AddedUtc })
        $verb = $(if ($member.CreatedUtc -is [datetime]) { 'created' } else { 'added' })
        # From the collector's files only an interval is known: the end of it is placed, and only when both ends agree.
        $points = @(if ($null -ne $time) { $time } elseif ($member.SeenAfterUtc -is [datetime] -and $member.SeenByUtc -is [datetime]) { $member.SeenAfterUtc; $member.SeenByUtc })
        $places = @(foreach ($point in $points) {
                if ($start -isnot [datetime]) { 'Unknown' }
                elseif ($point -lt $start) { 'BeforeSetup' }
                elseif ($end -is [datetime] -and $point -gt $end) { 'AfterSetup' }
                elseif ($end -is [datetime] -or $Administrators.Setup -eq 'InProgress') { 'DuringSetup' }
                else { 'Unknown' }
            })
        if ($places.Count) { $member.When = $(if (@($places | Select-Object -Unique).Count -eq 1) { $places[0] } else { 'Unknown' }) }
        $phaseLabel = $null
        if ($member.When -eq 'DuringSetup') {
            $inside = @($phases | Where-Object { $_.StartUtc -is [datetime] -and $points[0] -ge $_.StartUtc -and ($null -eq $_.EndUtc -or $points[-1] -le $_.EndUtc) })
            if ($inside.Count) { $phaseLabel = [string]$inside[-1].Label }
        }
        $place = $(switch ($member.When) { 'BeforeSetup' { ', before the setup of this device that the logs show' } 'DuringSetup' { ", during Windows setup$(if ($phaseLabel) { " ($($phaseLabel.ToLowerInvariant()))" })" } 'AfterSetup' { ', after Windows setup' } default { '' } })
        $by = $(if ($verb -eq 'created') { $member.CreatedBy } else { $member.AddedBy })
        $member.WhenText = $(if ($null -ne $time) { "It was $verb at $(& $clock $time)$place$(if ($by) { ", by $by" })." }
            elseif ($points.Count) { "It became an administrator between $(& $clock $points[0]) and $(& $clock $points[1])$place." }
            elseif ($Administrators.EventLog.State -eq 'Read') { "When it was created is not known: the Security log$(if ($Administrators.EventLog.FirstUtc -is [datetime]) { ", which starts at $(& $clock $Administrators.EventLog.FirstUtc)," }) has no event about it." }
            else { 'When it was created is not known.' })

        if ($member.Assessment -ne 'Unexpected') { continue }
        # What Intune ran at that time. The events are written to the second.
        if ($points.Count) {
            $member.Running = [object[]]@(foreach ($instance in $Instances) {
                    foreach ($run in @(Get-ITPropertyList $instance 'Results')) {
                        if ($null -eq $run -or $run.StartUtc -isnot [datetime] -or $run.EndUtc -isnot [datetime] -or $run.StartUtc.AddSeconds(-2) -gt $points[-1] -or $run.EndUtc.AddSeconds(2) -lt $points[0]) { continue }
                        [pscustomobject]@{ Flow = [string]$instance.Flow.Id; Key = [string]$instance.Key; Subject = [string]$instance.Label; StartUtc = $run.StartUtc; EndUtc = $run.EndUtc }
                        break
                    }
                })
        }
        $number++
        $shown = $(if ($member.Name) { $member.Name } else { $member.Sid })
        $laps = $Administrators.Laps
        $state = $(if ($member.Enabled -eq $true) { 'It is enabled.' } elseif ($member.Enabled -eq $false) { 'It is disabled.' } else { 'Whether it is enabled is not known.' })
        $summary = "The local account $shown is an administrator on this device, and nothing in this package explains why: it is not the built-in account, Windows LAPS does not manage it, and no policy adds it. $state $($member.WhenText)$(if ($laps.Detail) { " $($laps.Detail)" })"
        $cause = $null
        if ($member.Running.Count) {
            $names = @($member.Running | Select-Object -First 3 | ForEach-Object { $_.Subject })
            $cause = "$($names -join '; ')$(if ($member.Running.Count -gt 3) { " and $($member.Running.Count - 3) more" }) from Intune ran at the time it was $verb. This is a link by time only, not proof."
        }
        elseif ($(if ($verb -eq 'created') { $member.CreatedBySystem } else { $member.AddedBySystem })) { $cause = 'The SYSTEM account made it. Intune runs apps and scripts as SYSTEM, and so do installers and Windows itself.' }
        $file = [string]$Administrators.Source
        $evidence = @(
            New-ITAutopilotEvidence -SourceFile $file -Record $null -Excerpt "Member of $($Administrators.Group): $shown ($($member.Sid)); $(if ($member.Enabled -eq $false) { 'disabled' } elseif ($member.Enabled) { 'enabled' } else { 'enabled or not: not known' })"
            foreach ($record in $member.Records) {
                $item = New-ITAutopilotEvidence -SourceFile $file -Record $record.Record -Excerpt "Security log: $($record.Text)"
                $item.Timestamp = $record.TimeUtc
                $item.TimeBasis = 'Utc'
                $item.EventId = $record.EventId
                $item
            }
        )
        [pscustomobject]@{
            PSTypeName      = 'IntuneTroubleshooter.FactFinding'
            Id              = "$($rule.id).$number"
            Category        = 'LocalAdministrators'
            Title           = "$shown is an unexpected local administrator"
            Severity        = $(if ($member.Enabled -eq $false) { [string]$rule.disabledSeverity } else { [string]$rule.enabledSeverity })
            Confidence      = $(if ($laps.State -eq 'Managed' -and $laps.Basis -eq 'Name') { 'High confidence' } else { 'Confirmed' })
            Summary         = $summary
            Cause           = $cause
            CauseConfidence = $(if ($cause) { [string]$rule.causeConfidence })
            Mark            = $null
            Recommendations = [string[]]@(@($rule.recommendations) + @(if ($Administrators.Join -eq 'HybridJoined') { [string]$rule.hybrid }))
            References      = @(foreach ($name in @($rule.references) + @(if ($Administrators.Join -eq 'HybridJoined') { 'autopilot' }) + @(if ($member.Records.Count) { 'created' })) { $reference = Get-ITPropertyValue $catalog.references $name; if ($null -ne $reference) { [pscustomobject]@{ title = [string]$reference.title; url = [string]$reference.url } } })
            Evidence        = $evidence
            Setting         = $null
            InstanceKey     = $member.Sid
            Subject         = "Local account $shown"
            Problem         = New-ITFindingProblem ([string]$rule.title) ([string]$rule.many)
            ErrorCode       = $null
        }
    }
}
