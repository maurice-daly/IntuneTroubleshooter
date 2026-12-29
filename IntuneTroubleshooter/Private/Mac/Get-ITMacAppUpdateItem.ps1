function Get-ITMacAppUpdateName {
    <#
    .SYNOPSIS
        The name of the app an ID of Microsoft AutoUpdate stands for (Data/Facts/AppUpdatesMac.json); the ID itself when
        the data does not know it.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][string] $AppId)
    foreach ($app in (Get-ITPropertyValue (Get-ITFactCatalog -Name AppUpdatesMac) 'apps')) { if ([string](Get-ITPropertyValue $app 'id') -ceq $AppId) { return [string](Get-ITPropertyValue $app 'name') } }
    "App $(Format-ITFoundValue $AppId 40)"
}

function Get-ITMacAppUpdateInstance {
    <#
    .SYNOPSIS
        The updates of Microsoft apps a Mac package has records of: one instance for each app and version, one attempt
        for each download.
    .DESCRIPTION
        AutoUpdate gives every download an ID, and the records of the download and the install carry it (sharedId). What
        it wrote before the download, that it found the update and set a deadline, names the app and the version: it
        joins the download that follows. The same version downloaded again is another attempt.

        The helper's line about the app it updated names the app's file and no ID. It joins the update that was being
        installed (eventSequence): AutoUpdate installs one after the other. When the file has the name of another app
        this module knows, it joins that app's latest update instead.

        The version installed at collection joins the update to that version, at the end and without a time.

        An ID whose download is not in the log, at the start of it, names no version, so its records join nothing
        (counted in Stats).
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseLiteralInitializerForHashtable', '', Justification = 'Update and app IDs are compared ordinally; a literal is case-insensitive.')]
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Context)
    $flow = $Context.Knowledge.FlowById['macAppUpdate']
    if ($null -eq $flow) { return , @() }
    $all = Get-ITFlowItem -Context $Context -PatternId (Get-ITMacPatternId -Context $Context -Prefix 'maup.')
    $items = @(@($all | Where-Object { $_.PatternId -ne 'maup.now' }) + @($all | Where-Object { $_.PatternId -eq 'maup.now' }))
    $ordinal = [System.StringComparer]::Ordinal
    $instances = New-Object System.Collections.Specialized.OrderedDictionary ($ordinal)
    $byUpdate = New-Object System.Collections.Hashtable ($ordinal)
    $latest = New-Object System.Collections.Hashtable ($ordinal)
    $pending = New-Object System.Collections.Hashtable ($ordinal)
    $files = New-Object System.Collections.Hashtable ($ordinal)
    foreach ($app in (Get-ITPropertyValue (Get-ITFactCatalog -Name AppUpdatesMac) 'apps')) { $files["$([string](Get-ITPropertyValue $app 'name')).app"] = [string](Get-ITPropertyValue $app 'id') }
    $installing = $null
    $unlinked = 0

    $instanceOf = {
        param([string] $App, [string] $Version)
        $key = "$App|$Version"
        if (-not $instances.Contains($key)) {
            $name = Get-ITMacAppUpdateName -AppId $App
            $new = New-ITFlowInstance -Flow $flow -Key $key -KeyParts @{ app = $App; version = $Version } -Label "$name $Version"
            $new.Extra['Type'] = 'Microsoft app update'
            $new.Extra['AppId'] = $App
            $new.Extra['AppName'] = $name
            $new.Extra['Version'] = $Version
            $instances[$key] = $new
        }
        $instances[$key]
    }
    # The version as the app shows it, 16.118.1, is what people know, so it goes before the build.
    $relabel = {
        param($Instance, $Match)
        $shown = [string]$Match.Captures['newShort']
        $build = [string]$Match.Captures['new']
        if (-not $build) { $build = [string]$Match.Captures['version'] }
        if ($shown -and $shown -ne '?' -and $shown -cne $Instance.Extra['Version'] -and $build -ceq $Instance.Extra['Version']) { $Instance.Label = "$($Instance.Extra['AppName']) $(Format-ITFoundValue $shown 40) ($($Instance.Extra['Version']))" }
    }

    foreach ($match in $items) {
        $id = $match.PatternId
        $app = [string]$match.Captures['app']
        $version = [string]$match.Captures['version']
        if ($id -eq 'maup.now') {
            $key = "$app|$version"
            if (-not $instances.Contains($key)) { continue }
            $instance = $instances[$key]
            if ($instance.Attempts.Count -eq 0) { $null = Open-ITInstanceAttempt -Instance $instance -Pending $pending -Key $key -OpenedBy $match }
            $instance.Attempts[$instance.Attempts.Count - 1].Items.Add([pscustomobject]@{ M = $match; Link = 'sharedId' })
            & $relabel $instance $match
            continue
        }
        if ($id -in 'maup.accepted', 'maup.forced') {
            if (-not $app -or -not $version -or $app -eq '?' -or $version -eq '?') { $unlinked++; continue }
            $instance = & $instanceOf $app $version
            if ($id -eq 'maup.forced') {
                # The whole list is written at each look, so one record is enough for the next attempt: the latest.
                $waiting = $pending[$instance.Key]
                if ($null -ne $waiting) { for ($k = $waiting.Count - 1; $k -ge 0; $k--) { if ($waiting[$k].M.PatternId -eq 'maup.forced') { $waiting.RemoveAt($k) } } }
                $instance.Extra['DeadlineItem'] = $match
            }
            Add-ITPendingItem -Pending $pending -Key $instance.Key -Match $match
            continue
        }
        $update = [string]$match.Captures['update']
        if ($id -eq 'maup.begin') {
            if (-not $app -or -not $version -or $app -eq '?' -or $version -eq '?' -or $update -eq '?') { $unlinked++; continue }
            $instance = & $instanceOf $app $version
            $attempt = Open-ITInstanceAttempt -Instance $instance -Pending $pending -Key $instance.Key -OpenedBy $match
            $attempt.Items.Add([pscustomobject]@{ M = $match; Link = 'sharedId' })
            $instance.Extra['From'] = [string]$match.Captures['from']
            $byUpdate[$update] = [pscustomobject]@{ Instance = $instance; Attempt = $attempt }
            $latest[$app] = $byUpdate[$update]
            continue
        }
        $target = $null
        $link = 'sharedId'
        if ($id -in 'maup.app', 'maup.same') {
            $link = 'eventSequence'
            $target = $installing
            $named = $files[[string]$match.Captures['appName']]
            if ($named -and ($null -eq $target -or $target.Instance.Extra['AppId'] -cne $named)) { $target = $latest[$named] }
            if ($null -ne $target) { & $relabel $target.Instance $match }
        }
        else {
            if ($update) { $target = $byUpdate[$update] }
            if ($null -ne $target -and $id -eq 'maup.status') {
                $operation = [string]$match.Captures['operation']
                if ($operation -ceq 'Begin') { $installing = $target }
                elseif ($operation -ceq 'AppOpen') { $target.Instance.Extra['WaitsForClose'] = $true }
            }
        }
        if ($null -eq $target) { $unlinked++; continue }
        $target.Attempt.Items.Add([pscustomobject]@{ M = $match; Link = $link })
        if ($id -eq 'maup.status' -and [string]$match.Captures['operation'] -ceq 'End') { $installing = $null }
    }
    foreach ($key in @($instances.Keys)) {
        if ($null -eq $pending[$key]) { continue }
        $instance = $instances[$key]
        if ($instance.Attempts.Count -eq 0) { $null = Open-ITInstanceAttempt -Instance $instance -Pending $pending -Key $key }
    }
    $Context.Stats['macAppUpdate.recordsWithoutVersion'] = $unlinked
    , @($instances.Values)
}

function Set-ITMacAppUpdateStanding {
    <#
    .SYNOPSIS
        Works out what each update of a Microsoft app that did not end as installed means now, from the version of the
        app at collection, a later update of the same app, and the deadlines AutoUpdate holds.
    .DESCRIPTION
        Outcomes beside the engine's own, none of them a failure:
        - Superseded: not installed, and a newer version is installed or a later update was found.
        - Waiting: not installed yet. The label is the furthest step the log proves.
        - Overdue: not installed, and more than an hour past the deadline in AutoUpdate's latest list (MAUP-001).
        An install still going within the hour before the collection stays InProgress.

        A failed update is an earlier failure when this version or a newer one is installed, or a later update was found.
        It is still present when an older version is installed, and cannot be told when the version is not known.

        The installed version is from commands/apps.txt. An app that is not listed there, such as the helper for
        licences, is judged by the log alone. Sets Extra.Standing and, where it changes, Outcome.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Changes in-memory objects only.')]
    [CmdletBinding()]
    param([AllowEmptyCollection()][object[]] $Instances, [Parameter(Mandatory)] $Session)
    $installed = Get-ITMacMicrosoftApp -Session $Session
    $look = Get-ITMacAppUpdateLook -Session $Session
    $collected = $Session.CollectedAtUtc
    $standing = { param([string] $State, $Label, [string] $Why, $ReplacedBy) [pscustomobject]@{ State = $State; Label = $Label; Why = $Why; ReplacedBy = $ReplacedBy } }
    for ($i = 0; $i -lt $Instances.Count; $i++) {
        $instance = $Instances[$i]
        if ($null -eq $instance -or $null -eq $instance.Deciding) { continue }
        $id = $instance.Extra['AppId']
        $name = $instance.Extra['AppName']
        $target = $instance.Extra['Version']
        $app = $null
        foreach ($entry in $installed.Apps) { if ($entry.AppId -ceq $id) { $app = $entry } }
        $order = $null
        $now = $null
        if ($null -ne $app) {
            $now = $(if ($app.Version -and $app.Version -cne $app.Build) { "$($app.Version) ($($app.Build))" } else { $app.Build })
            $order = Compare-ITMacAppVersion $app.Build $target
            if ($null -eq $order) { $order = Compare-ITMacAppVersion $app.Version $target }
            # The version the update starts from is still there, whatever form the two have.
            if ($null -eq $order -and $instance.Extra['From'] -and $app.Build -ceq $instance.Extra['From']) { $order = -1 }
        }
        $instance.Extra['InstalledNow'] = $now
        $later = $null
        for ($k = $i + 1; $k -lt $Instances.Count; $k++) { if ($null -ne $Instances[$k] -and $Instances[$k].Extra['AppId'] -ceq $id) { $later = $Instances[$k] } }
        $deadline = $look.Deadlines[$id]
        $active = $null -ne $deadline -and $deadline.Version -ceq $target
        $overdue = $active -and $collected -is [datetime] -and ($collected - $deadline.Utc).TotalMinutes -gt 60
        if ($active) { $instance.Extra['ActiveDeadlineUtc'] = $deadline.Utc }

        if ($instance.Outcome -eq 'Failed') {
            $instance.Extra['Standing'] = $(
                if ($null -ne $order -and $order -ge 0) { & $standing 'earlier' 'Installed since' "The update failed, and at collection $name $now was installed." $null }
                elseif ($null -ne $later) { & $standing 'earlier' 'Later update found' "The update failed, and AutoUpdate found a later one since: $($later.Label)." $later.Key }
                elseif ($null -eq $order) { & $standing 'cannotTell' $null "The latest try failed, and the package does not show which version of $name is installed." $null }
                else { & $standing 'stillPresent' $null "The latest try failed, and at collection $name $now was installed." $null })
            $instance.Extra['Overdue'] = $overdue
            continue
        }
        if ($instance.Outcome -eq 'Installed') {
            if ($null -eq $order -or $order -ge 0 -or $null -ne $later) { continue }
            $instance.Outcome = 'Waiting'
            $instance.Extra['Standing'] = & $standing 'cannotTell' 'Older version now' "The log says it was installed, but at collection $name $now was installed." $null
            continue
        }
        if ($null -ne $order -and $order -eq 0) {
            $instance.Outcome = 'Installed'
            $instance.Extra['Standing'] = & $standing 'none' $null "At collection $name $now was installed." $null
            continue
        }
        if ($null -ne $order -and $order -gt 0) {
            $instance.Outcome = 'Superseded'
            $instance.Extra['Standing'] = & $standing 'none' 'Newer version installed' "The log does not show this version installed. At collection $name $now was installed, which is newer." $null
            continue
        }
        if ($null -ne $later) {
            $instance.Outcome = 'Superseded'
            $instance.Extra['Standing'] = & $standing 'none' 'Later update found' "The log does not show this version installed. AutoUpdate found a later one since: $($later.Label)." $later.Key
            continue
        }
        if ($null -eq $order) {
            if ($instance.Outcome -eq 'InProgress') { $instance.Outcome = 'NoOutcome' }
            $instance.Extra['Standing'] = & $standing 'cannotTell' $null "The log does not show it installed, and the package does not show which version of $name is installed." $null
            continue
        }
        if ($overdue) {
            $instance.Outcome = 'Overdue'
            $instance.Extra['Standing'] = & $standing 'stillPresent' $null "AutoUpdate had to install it by $(Format-ITMacFindingTime $deadline.Utc), and at collection $name $now was still installed." $null
            continue
        }
        $end = $instance.Deciding.EndUtc
        if ($instance.Outcome -eq 'InProgress' -and $end -is [datetime] -and $collected -is [datetime] -and ($collected - $end).TotalMinutes -le 60) {
            $instance.Extra['Standing'] = & $standing 'none' $null 'AutoUpdate was at work on it within the hour before the collection.' $null
            continue
        }
        $states = @{}
        foreach ($step in $instance.Deciding.Steps) { $states[$step.Id] = $step.State }
        $done = 'completed', 'completedAfterRetry'
        $word = $(if ($instance.Extra['WaitsForClose'] -and $states['install'] -in $done) { 'Waits for the app to close' } elseif ($states['install'] -in $done) { 'Ready to replace the app' } elseif ($states['download'] -in $done) { 'Downloaded' } else { 'Found' })
        $instance.Outcome = 'Waiting'
        $instance.Extra['Standing'] = & $standing 'none' $word "Not installed yet: at collection $name $now was installed. $(if ($active) { "AutoUpdate installs it by $(Format-ITMacFindingTime $deadline.Utc), and closes the app for it when that is needed." } else { 'An update that waits is not a problem by itself.' })" $null
    }
}

function Get-ITMacAppUpdateFinding {
    <#
    .SYNOPSIS
        The finding of one update of a Microsoft app: MAUP-001 when it is past its deadline, MAUP-002 when it keeps
        failing, MAUP-003 when one download failed and AutoUpdate has not tried again.
    .DESCRIPTION
        Nothing for an update that waits, for a failure that a later try, a newer version or a later update overcame, or
        for an error after an install that worked (maup.error).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Instance, [Parameter(Mandatory)] $Context, [Parameter(Mandatory)] $Presence)
    $deciding = $Instance.Deciding
    if ($null -eq $deciding) { return }
    $name = [string]$Instance.Extra['AppName']
    $now = [string]$Instance.Extra['InstalledNow']
    $deadline = $Instance.Extra['ActiveDeadlineUtc']
    $end = $Context.EvidenceEndUtc
    if ($Instance.Outcome -eq 'Overdue') {
        $states = @{}
        foreach ($step in $deciding.Steps) { $states[$step.Id] = $step.State }
        $done = 'completed', 'completedAfterRetry'
        $hours = $(if ($end -is [datetime] -and $deadline -is [datetime]) { ($end - $deadline).TotalHours } else { 0 })
        $values = @{
            update = $Instance.Label; app = $name; installed = $now; deadline = (Format-ITMacFindingTime $deadline)
            late = $(if ($hours -ge 48) { "$([Math]::Floor($hours / 24)) days" } elseif ([Math]::Floor($hours) -le 1) { 'over an hour' } else { "$([Math]::Floor($hours)) hours" })
            progress = $(if ($states['install'] -in $done) { ' The new version is ready in a copy, and has to take the place of the app.' } elseif ($states['download'] -in $done) { ' The update is downloaded.' } else { ' The log does not show the update downloaded.' })
        }
        $evidence = @(
            if ($null -ne $Instance.Extra['DeadlineItem']) { New-ITAnalysisEvidence -Match $Instance.Extra['DeadlineItem'] -Link 'sharedId' -Note 'The deadline.' }
            foreach ($match in (Get-ITPatternMatchList -Index $Context.Index -PatternId 'maup.now')) { if ([string]$match.Captures['app'] -ceq $Instance.Extra['AppId']) { New-ITAnalysisEvidence -Match $match -Link 'sharedId' -Note 'The version at collection.' } }
        )
        return New-ITFinding -RuleId 'MAUP-001' -Context $Context -Values $values -Instance $Instance -Step (Find-ITItemById -List $deciding.Steps -Value 'replace') -Confidence 'High confidence' -Presence $Presence -Evidence $evidence -FirstSeenUtc $deadline -LastSeenUtc $end -Code '' -Placed 'flow only'
    }
    if ($Instance.Outcome -ne 'Failed' -or $null -eq $deciding.FailingStep -or $Presence.State -notin 'stillPresent', 'cannotTell') { return }
    $failing = $deciding.FailingStep
    $detail = $null
    $domain = $null
    foreach ($hit in $failing.Hits) {
        if ($hit.Rule.State -ne 'failed') { continue }
        if ($hit.Item.M.Captures['detail']) { $detail = [string]$hit.Item.M.Captures['detail'] }
        if ($hit.Item.M.Captures['domain']) { $domain = [string]$hit.Item.M.Captures['domain'] }
    }
    $count = [Math]::Max(1, @($Instance.Results | Where-Object { $null -ne $_.FailingStep -and $_.FailingStep.State -eq 'failed' -and $_.FailingStep.Id -eq $failing.Id }).Count)
    $times = Get-ITStepTime -Step $failing -Result $deciding
    $advice = $(if ($failing.Id -eq 'download') { 'check that the Mac reaches the addresses Microsoft lists for AutoUpdate (Network requests in Office for Mac), also through a proxy or a firewall.' } else { "close $name, and check that nothing on the Mac stops Microsoft AutoUpdate from changing the app." })
    if ($failing.Id -eq 'download' -and $domain -and $domain -cne 'NSURLErrorDomain' -and $domain -ne '?') { $advice = "look up the code: it is from $(Format-ITFoundValue $domain 60) in macOS, and not from the network." }
    $values = @{
        update        = $Instance.Label
        stepLabel     = $failing.Label
        times         = $(if ($count -eq 1) { 'once' } else { "$count times" })
        when          = (Format-ITMacFindingTime $times[1])
        detailText    = $(if ($detail -and $detail -ne '?') { " (macOS wrote: $(Format-ITFoundValue $detail 100))" })
        codeText      = (Format-ITCodeText -Code $failing.Code -Knowledge $Context.Knowledge -Flow 'macAppUpdate')
        installedText = $(if ($now) { " At collection $name $now was installed." })
        deadlineText  = $(if ($Instance.Extra['Overdue'] -eq $true) { " Its deadline, $(Format-ITMacFindingTime $deadline), is past." } elseif ($deadline -is [datetime]) { " Its deadline is $(Format-ITMacFindingTime $deadline)." })
        advice        = $advice.Substring(0, 1).ToUpperInvariant() + $advice.Substring(1)
        advice2       = $advice
    }
    $rule = $(if ($count -ge 2 -or $failing.Id -ne 'download' -or $Instance.Extra['Overdue'] -eq $true) { 'MAUP-002' } else { 'MAUP-003' })
    New-ITFinding -RuleId $rule -Context $Context -Values $values -Instance $Instance -Step $failing -Confidence $failing.Confidence -Presence $Presence -Evidence (Get-ITStepEvidence -Step $failing) -Occurrences $count -FirstSeenUtc $times[0] -LastSeenUtc $times[1]
}
