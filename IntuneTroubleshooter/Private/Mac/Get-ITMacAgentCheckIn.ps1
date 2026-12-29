function Get-ITMacCheckInInstance {
    <#
    .SYNOPSIS
        The check-in of the Intune agent of a Mac: one instance, one attempt per try.
    .DESCRIPTION
        Before each check-in the agent asks the service whether the Mac is still enrolled ('verify enrollment status').
        That question opens an attempt, and the 'Starting sidecar gateway service checkin' that follows joins it, unless
        the question had failed or the attempt has a check-in already; then the check-in opens its own. The records of the
        policy fetch join the latest attempt; 'Finished' joins the latest check-in that has not finished (eventSequence:
        the records share no ID), and is left out when that one is not in the log. A request that failed on the network (magt.net.fail) joins only while the question
        waits for its answer.

        A request to the service that got no answer (magt.gw.fail) is not part of a check-in: it was seen while an app's
        content was asked for, and the app's finding names it (Get-ITMacInstanceFinding).

        Each attempt has Verify (None, Open, Ok or Failed), Standing and Offline. Extra holds Run (Get-ITMacAgentRun) and, when a
        try failed, Standing: how that is to be read, for Get-ITInstancePresence.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Context)
    $flow = $Context.Knowledge.FlowById['macAgentCheckIn']
    if ($null -eq $flow) { return $null }
    $items = Get-ITFlowItem -Context $Context -PatternId 'magt.verify.start', 'magt.verify.ok', 'magt.verify.fail', 'magt.net.fail', 'magt.checkin.start', 'magt.fetch.start', 'magt.fetch.apps', 'magt.fetch.scripts', 'magt.fetch.done', 'magt.checkin.done'
    if ($items.Count -eq 0) { return $null }
    $instance = New-ITFlowInstance -Flow $flow -Key 'macAgentCheckIn' -Label 'Agent check-in'
    $unplaced = $null
    $latest = $null
    $open = {
        param($OpenedBy)
        $attempt = New-ITFlowAttempt -Instance $instance -OpenedBy $OpenedBy
        $attempt | Add-Member -NotePropertyMembers @{ Verify = 'None'; CheckIn = $false; Fetched = $false; Standing = $false; Offline = $false }
        $attempt
    }
    foreach ($match in $items) {
        $id = $match.PatternId
        # A network failure outside the wait for the answer belongs to something else, such as the download of an app.
        if ($id -eq 'magt.net.fail' -and ($null -eq $latest -or $latest.Verify -ne 'Open')) { continue }
        if ($id -eq 'magt.verify.start') { $latest = & $open $match; $latest.Verify = 'Open' }
        elseif ($id -eq 'magt.checkin.start') {
            if ($null -eq $latest -or $latest.CheckIn -or $latest.Verify -notin 'Open', 'Ok') { $latest = & $open $match }
            $latest.CheckIn = $true
        }
        elseif ($id -eq 'magt.verify.fail') {
            # A log that starts while the agent waits holds the error without the question.
            if ($null -eq $latest -or $latest.Verify -ne 'Open') { $latest = & $open $match }
            $latest.Verify = 'Failed'
        }
        elseif ($id -eq 'magt.checkin.done') {
            $target = $null
            for ($i = $instance.Attempts.Count - 1; $i -ge 0; $i--) { if (-not $instance.Attempts[$i].Closed -and $instance.Attempts[$i].CheckIn) { $target = $instance.Attempts[$i]; break } }
            if ($null -eq $target) { $unplaced = $match; continue }
            $target.Closed = $true
            $target.Items.Add([pscustomobject]@{ M = $match; Link = 'eventSequence' })
            continue
        }
        # A log that starts in the middle of a check-in: its records are an attempt without a start.
        if ($null -eq $latest) { $latest = & $open $match }
        switch ($id) {
            'magt.verify.ok' { if ($latest.Verify -ne 'Failed') { $latest.Verify = 'Ok' } }
            'magt.net.fail' { if (Test-ITMacOfflineText ([string]$match.Captures['error'])) { $latest.Offline = $true } }
            'magt.fetch.done' { $latest.Fetched = $true }
            { $_ -like 'magt.fetch.*' } { $latest.CheckIn = $true }
        }
        $latest.Items.Add([pscustomobject]@{ M = $match; Link = 'eventSequence' })
    }
    # Nothing but the end of a check-in whose start is not in the log.
    if ($instance.Attempts.Count -eq 0) {
        if ($null -eq $unplaced) { return $null }
        $latest = & $open $unplaced
        $latest.Items.Add([pscustomobject]@{ M = $unplaced; Link = 'eventSequence' })
    }
    $attempts = [object[]]$instance.Attempts.ToArray()
    $run = Get-ITMacAgentRun -Attempts $attempts -Rule (Get-ITPropertyValue $Context.Knowledge.TimeRules 'agentCheckInRun')
    $instance.Extra['Run'] = $run
    if (@($attempts | Where-Object { $_.Verify -eq 'Failed' }).Count) { $instance.Extra['Standing'] = Get-ITMacAgentStanding -Attempts $attempts -Run $run -Context $Context }
    $instance
}

function Test-ITMacOfflineText {
    <#
    .SYNOPSIS
        Whether a network error in the agent's log says that the Mac was offline, in macOS's own words. A lost connection or
        a timeout does not say that.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([AllowNull()][AllowEmptyString()][string] $Text)
    $Text -match 'Internet connection appears to be offline'
}

function Get-ITMacAgentItem {
    <#
    .SYNOPSIS
        The latest match of a pattern in an attempt, or nothing.
    #>
    [CmdletBinding()]
    param([AllowNull()] $Attempt, [Parameter(Mandatory)][string] $PatternId)
    if ($null -eq $Attempt) { return }
    $found = $null
    foreach ($item in $Attempt.Items) { if ($item.M.PatternId -eq $PatternId) { $found = $item.M } }
    $found
}

function Get-ITMacAgentRun {
    <#
    .SYNOPSIS
        The tries of the agent that failed at the end of the log, one after the other, and whether they are more than a Mac
        that has just started explains (AnalysisRulesMac.json timeRules.agentCheckInRun).
    .DESCRIPTION
        A run counts (Standing) from minimumCount failures in a row over at least minimumHours, or offlineMinimumHours when
        every one of them says that the Mac was offline, with no success since. The time is that between the first and the last
        record of the run; when the log's times could not be converted to UTC it is taken on the log's own clock. The last attempt of
        a run that counts gets Standing, so that it decides the outcome (Get-ITMacAgentDecidingAttempt).
    .OUTPUTS
        An object with Count, FirstUtc, LastUtc, Hours, Offline, Standing and Attempts; nothing when the latest try that ended
        did not fail.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyCollection()][object[]] $Attempts, [AllowNull()] $Rule)
    $failed = [System.Collections.Generic.List[object]]::new()
    for ($i = $Attempts.Count - 1; $i -ge 0; $i--) {
        $attempt = $Attempts[$i]
        if ($attempt.Verify -eq 'Failed') { $failed.Insert(0, $attempt) }
        elseif ($attempt.Verify -eq 'Ok' -or $attempt.Fetched) { break }
    }
    if ($failed.Count -eq 0) { return }
    $last = Get-ITMacAgentItem -Attempt $failed[$failed.Count - 1] -PatternId 'magt.verify.fail'
    $first = $failed[0].Items[0].M
    $offline = @($failed | Where-Object { -not $_.Offline }).Count -eq 0
    $hours = $null
    if ($first.TimeUtc -is [datetime] -and $last.TimeUtc -is [datetime]) { $hours = ($last.TimeUtc - $first.TimeUtc).TotalHours }
    elseif ($first.Record.LocalTimestamp -is [datetime] -and $last.Record.LocalTimestamp -is [datetime]) { $hours = ($last.Record.LocalTimestamp - $first.Record.LocalTimestamp).TotalHours }
    $needed = $(if ($offline) { Get-ITMacRuleNumber -Rule $Rule -Name 'offlineMinimumHours' -Default 8 } else { Get-ITMacRuleNumber -Rule $Rule -Name 'minimumHours' -Default 2 })
    $standing = $failed.Count -ge (Get-ITMacRuleNumber -Rule $Rule -Name 'minimumCount' -Default 3 -Minimum 1) -and $null -ne $hours -and $hours -ge $needed
    if ($standing) { $failed[$failed.Count - 1].Standing = $true }
    [pscustomobject]@{ Count = $failed.Count; FirstUtc = $first.TimeUtc; LastUtc = $last.TimeUtc; Hours = $hours; Offline = $offline; Standing = $standing; Attempts = $failed.ToArray() }
}

function Get-ITMacAgentStanding {
    <#
    .SYNOPSIS
        How the failed tries of the agent are to be read at collection: stillPresent or cannotTell when they count
        (Get-ITMacAgentRun), none when a check-in succeeded and they do not.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][object[]] $Attempts, [AllowNull()] $Run, [Parameter(Mandatory)] $Context)
    $state = { param([string] $State, [string] $Why) [pscustomobject]@{ State = $State; Label = $null; Why = $Why; ReplacedBy = $null } }
    if ($null -ne $Run -and $Run.Standing) {
        $days = Get-ITMacRuleNumber -Rule (Get-ITPropertyValue $Context.Knowledge.TimeRules 'agentCheckInRun') -Name 'recentDays' -Default 2
        $end = $Context.EvidenceEndUtc
        if ($Run.LastUtc -isnot [datetime] -or $end -isnot [datetime]) { return & $state 'cannotTell' 'The time of the last try or the end of the evidence is not known.' }
        if (($end - $Run.LastUtc).TotalDays -gt $days) { return & $state 'cannotTell' "The last failed try is more than $days days before the end of the evidence, and the log holds none after it." }
        return & $state 'stillPresent' "The last $($Run.Count) tries of the agent failed, the latest within $days days of the end of the evidence, and none succeeded after it."
    }
    $since = $(if ($null -ne $Run) { $Run.Count } else { 0 })
    $before = @($Attempts | Where-Object { $_.Verify -eq 'Failed' }).Count - $since
    $succeeded = @($Attempts | Where-Object { $_.Fetched })
    $few = "$(if ($since -eq 1) { 'one try' } else { "$since tries" }) ended in an error. That is too few, or over too short a time, to call it a failure: the agent tries again by itself"
    if ($succeeded.Count -eq 0) {
        if ($since) { return & $state 'cannotTell' "The log holds no check-in that got its apps and scripts, and $few." }
        return & $state 'cannotTell' 'The log holds no check-in that got its apps and scripts.'
    }
    $done = Get-ITMacAgentItem -Attempt $succeeded[$succeeded.Count - 1] -PatternId 'magt.fetch.done'
    $why = "A check-in got its apps and scripts at $(Format-ITMacFindingTime $done.TimeUtc)."
    if ($since) { $why += " Since then $few." }
    if ($before) { $why += " Earlier, $(if ($before -eq 1) { 'one try' } else { "$before tries" }) ended in an error before a check-in started, and the agent tried again and succeeded. That is common right after a Mac starts, before it is online." }
    & $state 'none' $why
}

function Get-ITMacAgentDecidingAttempt {
    <#
    .SYNOPSIS
        The try that decides how the agent's check-in stands: the latest one when the failures at the end of the log count;
        nothing otherwise (Get-ITDecidingAttempt then takes the latest check-in that got its policies, else the latest try).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyCollection()][object[]] $Attempts)
    foreach ($attempt in $Attempts) { if ($null -ne $attempt.PSObject.Properties['Standing'] -and $attempt.Standing) { return $attempt } }
}

function Get-ITMacAgentTally {
    <#
    .SYNOPSIS
        How the agent's tries ended (Get-ITSessionTally): Succeeded when the apps and scripts arrived; Failed for the failures
        at the end of the log that count; NoEnd for every other try, such as those before the Mac was online.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Instance)
    $run = $Instance.Extra['Run']
    $succeeded = @($Instance.Attempts | Where-Object { $_.Fetched }).Count
    $failed = $(if ($null -ne $run -and $run.Standing) { $run.Count } else { 0 })
    [pscustomobject]@{ Succeeded = $succeeded; Failed = $failed; NoEnd = $Instance.Attempts.Count - $succeeded - $failed }
}

function Get-ITMacAgentFinding {
    <#
    .SYNOPSIS
        MAGT-001: the agent's check-ins fail, when the tries at the end of the log all ended in an error and that counts
        (Get-ITMacAgentRun). A few errors are no finding.
    .DESCRIPTION
        When the agent wrote for each of the tries that the Mac was offline, that is named as a possible cause and the finding is
        Medium: nothing then points to the agent or to Intune.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Instance, [Parameter(Mandatory)] $Context, [Parameter(Mandatory)] $Presence)
    $run = $Instance.Extra['Run']
    if ($null -eq $run -or -not $run.Standing) {
        # Tries that do not count are no loop of failures either.
        $Instance.Loops = @($Instance.Loops | Where-Object { $null -ne $_ -and $_.Step -ne 'verify' })
        return
    }
    $latest = $run.Attempts[$run.Count - 1]
    $good = $null
    foreach ($attempt in $Instance.Attempts) { if ($attempt.Fetched) { $good = Get-ITMacAgentItem -Attempt $attempt -PatternId 'magt.fetch.done' } }
    # The agent's words for each failure, the most frequent first.
    $words = @(foreach ($attempt in $run.Attempts) { [string](Get-ITMacAgentItem -Attempt $attempt -PatternId 'magt.verify.fail').Captures['error'] })
    $groups = @($words | Group-Object -CaseSensitive | Sort-Object -Property @{ Expression = 'Count'; Descending = $true }, Name)
    $reason = @(foreach ($group in @($groups | Select-Object -First 3)) { "'$(Format-ITFoundValue $group.Name 200)'$(if ($groups.Count -gt 1) { ", $($group.Count) of $($run.Count)" })" }) -join '; '
    $network = $null
    foreach ($attempt in $run.Attempts) { $seen = Get-ITMacAgentItem -Attempt $attempt -PatternId 'magt.net.fail'; if ($null -ne $seen) { $network = $seen } }
    $causes = @()
    if ($null -ne $network) {
        $said = "The agent's record of a request to $(Format-ITFoundValue ([string]$network.Captures['host']) 100) that failed while it waited: $(Format-ITFoundValue ([string]$network.Captures['error']) 200)"
        $causes = @(New-ITLikelyCause -Text $(if ($run.Offline) { 'The Mac had no internet connection when the agent tried.' } else { 'The agent''s requests did not get through the network.' }) -Confidence 'Possible' -Basis $said -Context $Context)
    }
    $values = @{
        count     = $run.Count
        firstText = (Format-ITMacFindingTime $run.FirstUtc)
        lastText  = (Format-ITMacFindingTime $run.LastUtc)
        succeeded = $(if ($null -ne $good) { "The last check-in that got its apps and scripts was at $(Format-ITMacFindingTime $good.TimeUtc)." } else { 'The log holds no check-in that got its apps and scripts.' })
        reason    = $reason
    }
    $evidence = @(
        New-ITAnalysisEvidence -Match (Get-ITMacAgentItem -Attempt $latest -PatternId 'magt.verify.fail') -Link 'eventSequence' -Note 'The latest try.'
        if ($null -ne $network) { New-ITAnalysisEvidence -Match $network -Link 'eventSequence' -Note 'A request that failed while the agent waited for the answer.' }
        New-ITAnalysisEvidence -Match (Get-ITMacAgentItem -Attempt $run.Attempts[0] -PatternId 'magt.verify.fail') -Link 'eventSequence' -Note "The first of the $($run.Count) that failed."
        if ($null -ne $good) { New-ITAnalysisEvidence -Match $good -Link 'eventSequence' -Note 'The last check-in that got its apps and scripts.' }
    )
    $step = Find-ITItemById -List $Instance.Deciding.Steps -Value 'verify'
    $finding = New-ITFinding -RuleId 'MAGT-001' -Context $Context -Values $values -Instance $Instance -Step $step -Confidence 'High confidence' -Presence $Presence -Evidence $evidence -LikelyCauses $causes -Occurrences $run.Count -FirstSeenUtc $run.FirstUtc -LastSeenUtc $run.LastUtc -Code ''
    if ($null -ne $finding -and $run.Offline) { $finding.Severity = 'Medium' }
    $finding
}
