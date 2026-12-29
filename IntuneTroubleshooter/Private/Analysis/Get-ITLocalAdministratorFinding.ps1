function Get-ITLocalAdministratorFinding {
    <#
    .SYNOPSIS
        Places every local administrator beside Windows setup (before, during or after it) and beside what Intune ran at that
        time, and makes one fact finding for each unexpected one.
    .DESCRIPTION
        This runs after the flows, which is why it is not made with the other facts (Get-ITFactSet): only then are the setup
        phases (Get-ITSetupPhase) and the runs of apps and scripts known. It fills When, WhenText and Running of
        Facts.LocalAdministrators.Members, and Setup (Finished, InProgress or Unknown).

        Running holds only what was installing or executing at that moment (Get-ITActiveRun), not what Intune checked
        then, and nothing when the Security log names another account than SYSTEM as the one that made it.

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
        $bySystem = $(if ($verb -eq 'created') { $member.CreatedBySystem } else { $member.AddedBySystem })
        if ($points.Count -and -not ($by -and $bySystem -eq $false)) {
            $member.Running = [object[]]@(Get-ITRunningAt -Instances $Instances -Patterns $catalog.runs -FromUtc $points[0] -ToUtc $points[-1])
        }
        $number++
        $shown = $(if ($member.Name) { $member.Name } else { $member.Sid })
        $laps = $Administrators.Laps
        $state = $(if ($member.Enabled -eq $true) { 'It is enabled.' } elseif ($member.Enabled -eq $false) { 'It is disabled.' } else { 'Whether it is enabled is not known.' })
        $summary = "The local account $shown is an administrator on this device, and nothing in this package explains why: it is not the built-in account, Windows LAPS does not manage it, and no policy adds it. $state $($member.WhenText)$(if ($laps.Detail) { " $($laps.Detail)" })"
        $cause = $null
        if ($member.Running.Count) { $cause = Get-ITRunningCause -Running $member.Running -Kinds $catalog.runKinds -Verb $verb }
        elseif ($bySystem) { $cause = 'The SYSTEM account made it. Intune runs apps and scripts as SYSTEM, and so do installers and Windows itself.' }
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

function Get-ITRunningAt {
    <#
    .SYNOPSIS
        The apps and scripts that were installing or executing at a time, or between two times: the Running of a local
        administrator, on Windows and on a Mac.
    .DESCRIPTION
        One entry for each app or script, from its first run that overlaps (Get-ITActiveRun). Two seconds are allowed on
        either side, because the time an account was made is known to the second.
    .OUTPUTS
        Objects with Flow, Key, Subject, StartUtc and EndUtc.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param([AllowNull()][AllowEmptyCollection()][object[]] $Instances, [Parameter(Mandatory)] $Patterns, [Parameter(Mandatory)][datetime] $FromUtc, [Parameter(Mandatory)][datetime] $ToUtc)
    foreach ($instance in $Instances) {
        if ($null -eq $instance) { continue }
        foreach ($run in @(Get-ITActiveRun -Instance $instance -Patterns $Patterns)) {
            # Differences, not AddSeconds: a time at either end of the calendar would be an error.
            if (($run.StartUtc - $ToUtc).TotalSeconds -gt 2 -or ($FromUtc - $run.EndUtc).TotalSeconds -gt 2) { continue }
            [pscustomobject]@{ Flow = [string]$instance.Flow.Id; Key = [string]$instance.Key; Subject = [string]$instance.Label; StartUtc = $run.StartUtc; EndUtc = $run.EndUtc }
            break
        }
    }
}

function Get-ITRunningCause {
    <#
    .SYNOPSIS
        The cause of an unexpected local administrator in words, from what was running at that time (Get-ITRunningAt).
        It names three at most, and says that the link is by time only.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][object[]] $Running, [Parameter(Mandatory)] $Kinds, [Parameter(Mandatory)][string] $Verb)
    # A subject is 'Name (ID)', or the ID alone: the logs do not name scripts.
    $names = @($Running | Select-Object -First 3 | ForEach-Object {
            $kind = [string](Get-ITPropertyValue $Kinds $_.Flow)
            if ($_.Subject -match '^(.+?) \([0-9A-Fa-f]{8}(-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}\)$') { "the $kind $($Matches[1])" }
            elseif ($_.Subject -match '^\{?[0-9A-Fa-f]{8}(-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}\}?$') { "the $kind with the ID $($_.Subject)" }
            else { "the $kind $($_.Subject)" }
        })
    "Intune was running this at the time it was ${Verb}: $($names -join '; ')$(if ($Running.Count -gt 3) { "; and $($Running.Count - 3) more" }). This is a link by time only, not proof."
}

function Get-ITActiveRun {
    <#
    .SYNOPSIS
        When an app or script was really installing or executing, per attempt: from the first to the last log record of the
        run itself.
    .DESCRIPTION
        An attempt (Measure-ITFlowAttempt) is longer than that. It starts with the policy, the detection or the schedule
        checks and ends with the report to Intune, so an attempt of a remediation that runs once a day covers the whole
        day. The patterns that belong to a run are data (runs in LocalAdministrators.json and AdministratorsMac.json). An attempt without one of them
        ran nothing and gives nothing. A detection script logs only its end, so a remediation starts at the record that
        opened the attempt; a run whose end is not in the log lasts to the end of the attempt.
    .OUTPUTS
        Objects with StartUtc and EndUtc.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param([Parameter(Mandatory)] $Instance, [Parameter(Mandatory)] $Patterns)
    $set = Get-ITPropertyValue $Patterns ([string]$Instance.Flow.Id)
    if ($null -eq $set) { return }
    foreach ($result in @(Get-ITPropertyList $Instance 'Results')) {
        if ($null -eq $result) { continue }
        $times = [System.Collections.Generic.List[datetime]]::new()
        $last = $null
        foreach ($step in $result.Steps) {
            foreach ($hit in $step.Hits) {
                $match = $hit.Item.M
                if ($match.PatternId -notin $set.records -or $match.TimeUtc -isnot [datetime]) { continue }
                $times.Add($match.TimeUtc)
                if ($null -eq $last -or $match.TimeUtc -ge $last.TimeUtc) { $last = [pscustomobject]@{ TimeUtc = $match.TimeUtc; State = [string]$hit.Rule.State } }
            }
        }
        if ($times.Count -eq 0) { continue }
        $opens = [string](Get-ITPropertyValue $set 'opens')
        if ($opens) {
            $attempt = Find-ITItemById -List $Instance.Attempts -Value $result.Index -Property 'Index'
            if ($null -ne $attempt) { foreach ($item in $attempt.Items) { if ($item.M.PatternId -eq $opens -and $item.M.TimeUtc -is [datetime]) { $times.Add($item.M.TimeUtc) } } }
        }
        if ($last.State -eq 'inProgress' -and $result.EndUtc -is [datetime]) { $times.Add($result.EndUtc) }
        $times.Sort()
        [pscustomobject]@{ StartUtc = $times[0]; EndUtc = $times[$times.Count - 1] }
    }
}
