function Get-ITStateHistoryFinding {
    <#
    .SYNOPSIS
        Fact findings for each app, script or setup item that failed and then succeeded while the Autopilot collector
        ran, when nothing else in the result shows the failure (owner decision of 21 December 2026, docs/adr/0022).
    .DESCRIPTION
        The logs roll over and the registry export holds only the last state, so a failure during setup can be known from
        the collector's registry snapshots alone (Facts.StateHistory). Each becomes one finding: severity Informational,
        so it never heads the report, and state recovered (Get-ITFactFindingState).

        One finding for one app or script: its items (the Enrollment Status Page's and the Intune Management Extension's,
        for the device and for users) are taken together by their ID. There is none when:
        - an item of it that failed is not finished at the end (failed again, or in progress): the registry at
          collection has that state, and the flows read it;
        - a finding names it, or the flows followed it and saw a failed attempt (state recovered, outcome Failed): the
          Apps page shows that.

        An item without an ID (a setup provider, an app the page names another way) goes by the ID in its name, or by its
        name.

        This runs after the flows, which is why it is not made with the other facts (Get-ITFactSet).
    .OUTPUTS
        Fact findings, as Facts.Findings holds them. They are numbered in the order of Facts.StateHistory.Items.
    #>
    [CmdletBinding()]
    param(
        [AllowNull()] $History,
        [AllowEmptyCollection()][object[]] $Findings = @(),
        [AllowEmptyCollection()][object[]] $Instances = @(),
        [Parameter(Mandatory)] $Knowledge
    )
    if ($null -eq $History -or [string](Get-ITPropertyValue $History 'Evidence') -cne 'Read') { return }
    $groups = [ordered]@{}
    foreach ($item in @(Get-ITPropertyList $History 'Items')) {
        if ($null -eq $item) { continue }
        $key = Get-ITStateHistoryKey -Item $item
        if (-not $key) { continue }
        if ($null -eq $groups[$key]) { $groups[$key] = [System.Collections.Generic.List[object]]::new() }
        $groups[$key].Add($item)
    }
    $recovered = [ordered]@{}
    foreach ($key in $groups.Keys) {
        $failed = @(foreach ($item in $groups[$key]) { if ([int](Get-ITPropertyValue $item 'Failures') -gt 0) { $item } })
        if ($failed.Count -eq 0) { continue }
        if (@(foreach ($item in $failed) { if ((Get-ITPropertyValue $item 'Recovered') -ne $true) { $item } }).Count) { continue }
        $recovered[$key] = $failed
    }
    if ($recovered.Count -eq 0) { return }

    # What the rest of the result says, as text to look the IDs up in.
    $shown = (@(
            foreach ($finding in $Findings) { if ($null -ne $finding) { foreach ($name in 'InstanceKey', 'Subject', 'Title', 'WhatHappened') { [string](Get-ITPropertyValue $finding $name) } } }
            foreach ($instance in $Instances) { if ($null -ne $instance -and ($instance.Outcome -eq 'Failed' -or $instance.Presence -eq 'recovered')) { [string]$instance.Key; [string]$instance.Label } }
        ) -join "`n").ToUpperInvariant()

    $definition = (Get-ITFactCatalog -Name StateHistory).finding
    $number = 0
    foreach ($key in $recovered.Keys) {
        if ($shown.Contains($key.ToUpperInvariant())) { continue }
        $items = $recovered[$key]
        # The item that tells most: one with an error code, else the first.
        $main = $null
        $mainFailure = $null
        foreach ($item in $items) {
            $failure = Get-ITStateHistoryFailure -Item $item
            if ($null -eq $failure) { continue }
            if ($null -eq $main -or ($failure.Code -and -not $mainFailure.Code)) { $main = $item; $mainFailure = $failure }
        }
        if ($null -eq $main) { continue }
        $states = @(Get-ITPropertyList $main 'States')
        $end = $states[$states.Count - 1]

        # The name the flows gave it, when they followed it: 'Name (ID)'.
        $subject = $null
        foreach ($instance in $Instances) { if ($null -ne $instance -and ([string]$instance.Key).ToUpperInvariant().Contains($key.ToUpperInvariant())) { $subject = [string]$instance.Label; break } }
        if (-not $subject -or $subject -eq $key) { $subject = "$($main.KindTitle) $key" }

        $number++
        $ended = @{ Win32App = 'was installed'; EspApp = 'was installed' }[[string]$main.Kind]
        if (-not $ended) { $ended = 'succeeded' }
        $evidence = @(foreach ($item in ($items | Select-Object -First 3)) {
                $failure = Get-ITStateHistoryFailure -Item $item
                $own = @(Get-ITPropertyList $item 'States')
                foreach ($state in @($failure, $own[$own.Count - 1])) { if ($null -ne $state) { New-ITStateHistoryEvidence -Item $item -State $state } }
            })
        $info = Get-ITCodeInfo -Code $mainFailure.Code -Knowledge $Knowledge
        [pscustomobject]@{
            PSTypeName  = 'IntuneTroubleshooter.FactFinding'
            Id          = "StateHistory.Recovered.$number"
            Category    = 'StateHistory'
            Title       = "$subject failed and then $ended; only the collector saw the failure"
            Severity    = [string]$definition.severity
            Confidence  = [string]$definition.confidence
            Summary     = "The Autopilot collector's registry snapshots show the state '$(Format-ITStateHistoryText $mainFailure)'$(Format-ITCodeText -Code $mainFailure.Code -Knowledge $Knowledge)$(Format-ITStateHistoryTime $mainFailure.Utc) and '$(Format-ITStateHistoryText $end)'$(Format-ITStateHistoryTime $end.Utc). $($definition.summary)"
            Cause       = $(if ($null -ne $info -and $info.Meaning) { "The error code $($info.Code)$(if ($info.Hex -and $info.Hex -ne $info.Code.ToLowerInvariant()) { " ($($info.Hex))" })$(if ($info.Name) { ", $($info.Name): " } else { ': ' })$($info.Meaning)$(if ($info.Detail) { " $($info.Detail)" })" })
            Mark        = $(if ($null -ne $info -and $info.Meaning) { 'Documented' })
            References  = @($definition.references)
            Evidence    = $evidence
            Setting     = $null
            InstanceKey = $key
            Subject     = $subject
            Problem     = New-ITFindingProblem ([string]$definition.problem) ([string]$definition.problems)
            ErrorCode   = New-ITFindingCode -Info $info
        }
    }
}

function Get-ITStateHistoryKey {
    <#
    .SYNOPSIS
        What names an item of the state history: its ID, else the ID in its name (the Enrollment Status Page names a
        line-of-business app by a path with its product code), else its name. Nothing for a setup phase.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] $Item)
    $id = [string](Get-ITPropertyValue $Item 'Id')
    if ($id) { return $id.ToLowerInvariant() }
    $name = [string](Get-ITPropertyValue $Item 'Name')
    if ($name -match '[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}') { return $Matches[0].ToLowerInvariant() }
    if ($name) { return $name }
}

function Get-ITStateHistoryFailure {
    <#
    .SYNOPSIS
        The last failed state of an item of the state history, or nothing.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Item)
    $found = $null
    foreach ($state in @(Get-ITPropertyList $Item 'States')) { if ($null -ne $state -and [string](Get-ITPropertyValue $state 'Outcome') -eq 'Failed') { $found = $state } }
    $found
}

function Format-ITStateHistoryText {
    <#
    .SYNOPSIS
        A state's meaning, else the state as found.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] $State)
    if ($State.Text) { return [string]$State.Text }
    Format-ITFoundValue $State.State
}

function Format-ITStateHistoryTime {
    <#
    .SYNOPSIS
        ' at 2026-07-02 13:10:00 UTC', or ' at a time not recorded'.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] $Utc)
    if ($Utc -is [datetime]) { return ' at ' + $Utc.ToString('yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture) + ' UTC' }
    ' at a time not recorded'
}

function New-ITStateHistoryEvidence {
    <#
    .SYNOPSIS
        One evidence item of a state history finding: the snapshot, the registry key and the state in it.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Creates an in-memory object only.')]
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Item, [Parameter(Mandatory)] $State)
    $time = $(if ($State.Utc -is [datetime]) { $State.Utc })
    [pscustomobject]@{
        PSTypeName    = 'IntuneTroubleshooter.Evidence'
        SourceFile    = $State.Snapshot
        Record        = $Item.Key
        Timestamp     = $time
        TimeBasis     = $(if ($null -ne $time) { 'Utc' })
        EventId       = $null
        CorrelationId = $null
        Excerpt       = Format-ITFoundValue "$($Item.KindTitle): state $($State.State)$(if ($State.Text) { " ($($State.Text))" })$(if ($State.Code) { ", error code $($State.Code)" })" 300
    }
}
