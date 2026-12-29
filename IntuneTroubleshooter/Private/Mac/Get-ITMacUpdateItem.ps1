function Get-ITMacUpdateInstance {
    <#
    .SYNOPSIS
        The updates of macOS a Mac package has records of: one instance per version, one attempt per try to install it.
    .DESCRIPTION
        A record that names the version joins it by that (sharedId). The records of a download, an install and a restart
        name none: they join the update macOS named last before them (eventSequence), in this order: the version macOS
        puts into its list during the same install (mupd.set, between Applying and Applied); the update macOS had found
        for a declaration, or called downloaded or prepared; the update on offer, when only one was. With two on offer,
        a new release and an update of the old one, nothing says which is meant, and the record joins none (counted in
        Stats).

        An attempt goes from the first record of the version to the start of the Mac on it. When the Mac starts on an
        older version after an install, that ends the attempt as failed, and the next record opens a new one. After a
        version is installed, only a new install of it counts: declarations and offers for it can come again and mean
        nothing.

        The entries of macOS's own lists join the attempt that was open or last at their time. An entry whose time is
        not known is joined at the end, so that it never makes a later record look late.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Context)
    $flow = $Context.Knowledge.FlowById['macUpdate']
    if ($null -eq $flow) { return , @() }
    $all = Get-ITFlowItem -Context $Context -PatternId (Get-ITMacPatternId -Context $Context -Prefix 'mupd.')
    $items = @(@($all | Where-Object { $null -ne $_.TimeUtc -and $_.PatternId -ne 'mupd.now' }) + @($all | Where-Object { $null -eq $_.TimeUtc -and $_.PatternId -ne 'mupd.now' }) + @($all | Where-Object { $_.PatternId -eq 'mupd.now' }))
    $instances = [ordered]@{}
    $state = @{ Named = $null; Offered = @{}; Applying = $null; Back = $false; Unlinked = 0 }

    $instanceOf = {
        param([string] $Version, $Match)
        if (-not $instances.Contains($Version)) {
            $new = New-ITFlowInstance -Flow $flow -Key $Version -KeyParts @{ version = $Version } -Label "macOS $Version"
            $new.Extra['Type'] = 'macOS update'
            $new.Extra['Installed'] = $false
            $instances[$Version] = $new
        }
        $instances[$Version]
    }
    $join = {
        param([string] $Version, $Match, [string] $Link)
        $instance = & $instanceOf $Version $Match
        $last = $(if ($instance.Attempts.Count) { $instance.Attempts[$instance.Attempts.Count - 1] })
        if ($null -eq $last -or $last.Closed) { $last = New-ITFlowAttempt -Instance $instance -OpenedBy $Match }
        $last.Items.Add([pscustomobject]@{ M = $Match; Link = $Link })
    }

    for ($i = 0; $i -lt $items.Count; $i++) {
        $match = $items[$i]
        $id = $match.PatternId
        $version = ConvertTo-ITMacVersion ([string]$match.Captures['version'])

        if ($id -eq 'mupd.now') {
            if ($version -and $instances.Contains($version)) {
                $instance = $instances[$version]
                $instance.Attempts[$instance.Attempts.Count - 1].Items.Add([pscustomobject]@{ M = $match; Link = 'sharedId' })
            }
            continue
        }
        if ($id -in 'mupd.list', 'mupd.receipt') {
            if (-not $version) { continue }
            $instance = & $instanceOf $version $match
            if ($instance.Attempts.Count -eq 0) { $null = New-ITFlowAttempt -Instance $instance -OpenedBy $match }
            $instance.Attempts[$instance.Attempts.Count - 1].Items.Add([pscustomobject]@{ M = $match; Link = 'sharedId' })
            $instance.Extra['Installed'] = $true
            continue
        }
        if ($id -eq 'mupd.start') {
            $state.Named = $null
            $state.Offered = @{}
            if ($null -eq $state.Applying) { continue }
            $instance = $instances[$state.Applying]
            $order = Compare-ITMacVersion $version $state.Applying
            if ($null -eq $order -or $order -gt 0) { continue }
            $last = $instance.Attempts[$instance.Attempts.Count - 1]
            if ($order -eq 0) {
                $last.Items.Add([pscustomobject]@{ M = $match; Link = 'sharedId' })
                $instance.Extra['Installed'] = $true
                $state.Applying = $null
            }
            elseif (-not $state.Back) {
                # The Mac is back on an older version: said once, at the first start. A later start on the new one still
                # joins the update.
                $state.Back = $true
                $last.Items.Add([pscustomobject]@{ M = $match; Link = 'eventSequence' })
                $instance.Extra['Installed'] = $false
                $last.Closed = $true
            }
            continue
        }
        if ($id -eq 'mupd.declare.fail' -or $id -eq 'mupd.dl.none') { continue }

        $link = 'sharedId'
        if ($version) {
            if ($id -in 'mupd.found', 'mupd.downloaded', 'mupd.prepared', 'mupd.set') { $state.Named = $version }
            elseif ($id -eq 'mupd.offered') { $state.Offered[$version] = $true }
        }
        else {
            $link = 'eventSequence'
            if ($id -eq 'mupd.apply') {
                # The version macOS writes into its list before the same install ends is the surest name for it.
                for ($k = $i + 1; $k -lt $items.Count; $k++) {
                    if ($items[$k].PatternId -in 'mupd.apply', 'mupd.start') { break }
                    if ($items[$k].PatternId -eq 'mupd.set') { $version = ConvertTo-ITMacVersion ([string]$items[$k].Captures['version']); break }
                }
            }
            elseif ($id -in 'mupd.applied', 'mupd.reboot') { $version = $state.Applying }
            if (-not $version) { $version = $state.Named }
            if (-not $version -and $state.Offered.Count -eq 1) { $version = @($state.Offered.Keys)[0] }
            if (-not $version) { $state.Unlinked++; continue }
        }
        if ($id -eq 'mupd.apply') {
            $state.Applying = $version
            $state.Back = $false
            $instance = & $instanceOf $version $match
            # A version that was installed before is installed again: another attempt.
            if ($instance.Extra['Installed'] -and $instance.Attempts.Count) { $instance.Attempts[$instance.Attempts.Count - 1].Closed = $true; $instance.Extra['Installed'] = $false }
        }
        elseif ($instances.Contains($version) -and $instances[$version].Extra['Installed'] -and $version -cne $state.Applying) { continue }
        & $join $version $match $link
        if ($id -eq 'mupd.set') { $instances[$version].Extra['Installed'] = $true }
    }
    $Context.Stats['macUpdate.recordsWithoutVersion'] = $state.Unlinked
    , @($instances.Values)
}

function Set-ITMacUpdateStanding {
    <#
    .SYNOPSIS
        Works out what an update of macOS that did not end as installed means now, from the version the Mac runs.
    .DESCRIPTION
        An update that is on offer, downloaded or prepared is not a problem, and neither is one that a newer version
        overtook. So these get outcomes of their own, which the report does not count as failures:
        - Superseded: not installed, and the Mac runs a newer version.
        - Waiting: not installed yet. The label is the furthest step the package proves.
        - Overdue: not installed, and past the time a declaration enforces (Get-ITMacUpdateDeclaration, rule MUPD-001).
        A failed update is an earlier failure when the Mac runs a newer version, still present when it runs an older
        one, and cannot be told when the version is not known. An update macOS lists as installed, while the Mac ran an
        older version at collection and no start shows why, is Waiting too: it may need the restart.

        Sets Extra.Standing (State, Label, Why, ReplacedBy) and, for the three above, Outcome.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Changes in-memory objects only.')]
    [CmdletBinding()]
    param([AllowEmptyCollection()][object[]] $Instances, [Parameter(Mandatory)] $Session)
    $running = (Get-ITMacRunningVersion -Session $Session).Version
    $declared = Get-ITMacUpdateDeclaration -Session $Session
    $standing = { param([string] $State, $Label, [string] $Why) [pscustomobject]@{ State = $State; Label = $Label; Why = $Why; ReplacedBy = $null } }
    foreach ($instance in $Instances) {
        if ($null -eq $instance -or $null -eq $instance.Deciding) { continue }
        $order = Compare-ITMacVersion $running $instance.Key
        if ($instance.Outcome -eq 'Failed') {
            $instance.Extra['Standing'] = $(
                if ($null -eq $order) { & $standing 'cannotTell' $null 'The latest try failed, and the package does not show which version of macOS the Mac runs.' }
                elseif ($order -gt 0) { & $standing 'earlier' 'Newer version installed' "The update failed, and the Mac runs macOS $running now." }
                else { & $standing 'stillPresent' $null "The latest try failed, and at collection the Mac ran macOS $running." })
            continue
        }
        if ($instance.Outcome -eq 'Installed') {
            if ($null -eq $order -or $order -ge 0) { continue }
            $instance.Outcome = 'Waiting'
            $instance.Extra['Standing'] = & $standing 'cannotTell' 'Not running yet' "The records say it was installed, but at collection the Mac ran macOS $running. It may be waiting for a restart."
            continue
        }
        if ($null -eq $order) { $instance.Extra['Standing'] = & $standing 'cannotTell' $null 'No record shows it installed, and the package does not show which version of macOS the Mac runs.'; continue }
        if ($order -gt 0) {
            $instance.Outcome = 'Superseded'
            $instance.Extra['Standing'] = & $standing 'none' 'Newer version runs' "This version was never installed. The Mac runs macOS $running, which is newer."
            continue
        }
        if ($order -eq 0) { continue }
        $furthest = $null
        foreach ($step in $instance.Deciding.Steps) { if ($step.Basis -in 'direct', 'startedAndFollowed' -and $step.State -in 'completed', 'completedAfterRetry') { $furthest = $step.Id } }
        $word = $(switch ($furthest) { 'prepare' { 'Ready to install' } 'download' { 'Downloaded' } 'offer' { 'On offer' } 'policy' { 'Asked for by policy' } default { $null } })
        $overdue = $null
        foreach ($entry in $declared.Active) { if ((Compare-ITMacVersion $entry.Version $instance.Key) -eq 0 -and $entry.Overdue -eq $true) { $overdue = $entry } }
        if ($null -ne $overdue) {
            $instance.Outcome = 'Overdue'
            $instance.Extra['Standing'] = & $standing 'stillPresent' $null "A declaration enforces this version by $(Format-ITMacFindingTime $overdue.DeadlineUtc), and at collection the Mac still ran macOS $running."
        }
        elseif ($instance.Outcome -ne 'InProgress') {
            $instance.Outcome = 'Waiting'
            $instance.Extra['Standing'] = & $standing 'none' $word "Not installed yet: at collection the Mac ran macOS $running. An update that waits is not a problem by itself."
        }
    }
}

function Get-ITMacUpdateFinding {
    <#
    .SYNOPSIS
        The finding of one update of macOS that failed: MUPD-002, or MUPD-004 when the Mac runs a newer version now.
    .DESCRIPTION
        Nothing for an update that waits, was overtaken or is installed. An update past its enforced time is a fact
        finding (MUPD-001, Get-ITMacUpdateFact), because it comes from the declaration and not from a failed step.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Instance, [Parameter(Mandatory)] $Context, [Parameter(Mandatory)] $Presence)
    $deciding = $Instance.Deciding
    if ($Instance.Outcome -ne 'Failed' -or $null -eq $deciding -or $null -eq $deciding.FailingStep) { return }
    $failing = $deciding.FailingStep
    $detail = $null
    $started = $null
    foreach ($hit in $failing.Hits) {
        if ($hit.Rule.State -ne 'failed') { continue }
        if ($hit.Item.M.Captures['detail']) { $detail = [string]$hit.Item.M.Captures['detail'] }
        if ($hit.Item.M.PatternId -eq 'mupd.start') { $started = [string]$hit.Item.M.Captures['version'] }
    }
    $count = @($Instance.Results | Where-Object { $null -ne $_.FailingStep -and $_.FailingStep.State -eq 'failed' -and $_.FailingStep.Id -eq $failing.Id }).Count
    $values = @{
        update      = $Instance.Label
        stepLabel   = $failing.Label
        detailText  = $(if ($detail) { " (macOS wrote: $(Format-ITFoundValue $detail 200))" })
        codeText    = (Format-ITCodeText -Code $failing.Code -Knowledge $Context.Knowledge -Flow 'macUpdate')
        startedText = $(if ($started) { " After the install the Mac started on macOS $(Format-ITFoundValue $started 40), not on the new version." })
    }
    $times = Get-ITStepTime -Step $failing -Result $deciding
    $rule = $(if ($Presence.State -eq 'earlier') { 'MUPD-004' } else { 'MUPD-002' })
    New-ITFinding -RuleId $rule -Context $Context -Values $values -Instance $Instance -Step $failing -Confidence $failing.Confidence -Presence $Presence -Evidence (Get-ITStepEvidence -Step $failing) -Occurrences ([Math]::Max(1, $count)) -FirstSeenUtc $times[0] -LastSeenUtc $times[1]
}
