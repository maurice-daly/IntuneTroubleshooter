function Get-ITSetupPhase {
    <#
    .SYNOPSIS
        How long the device and user phases of Windows setup took (Autopilot.Phases in the result).
    .DESCRIPTION
        From records already matched, no other read:
        - Enrollment Status Page (event 62407 in Shell-Core/Operational, pattern esp.page): each phase runs from
          ESPProgress_Category_Started to _Category_Success of its category: DevicePreparationCategory and
          DeviceSetupCategory (Device), AccountSetupCategory (User). The parts of a phase are the page's
          <what>Installation_Started and _Succeeded or _Skipped milestones; they run at the same time.
        - Autopilot device preparation (patterns apdp.page and apdp.provider): the agent install, then each provisioning
          provider, whose record holds its result and duration (its start is the record's time less the duration), and the
          restart between RebootDevice_InitiatingRebootTransition and the next page record. All of it is the device's:
          device preparation tracks no user phase.

        A device can hold more than one setup (a reset, for example). The last one is described and the earlier ones are
        counted: a new one starts with a start record after a new enrollment (enr.ok), or, when the enrollment log no longer
        holds one, more than a day after the record before it.

        State is completed, inProgress (started, and no end is in the logs), skipped (with why), notTracked, noEvidence, or
        unrecognised with what was found. A page milestone or provider result this module does not know is listed in Unrecognised, and is
        never taken for a success or a failure. Times that cannot be read leave Seconds empty. Returns $null when the
        package has no Enrollment Status Page and no device preparation evidence; Status is NotFound, with Reason, when a
        setup flow was found without the records that time it.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Context, [bool] $HasFlow)
    $unknown = [System.Collections.Generic.List[string]]::new()
    $enrolled = @(foreach ($match in (Get-ITPatternMatchList -Index $Context.Index -PatternId 'enr.ok')) { if ($match.TimeUtc -is [datetime]) { $match.TimeUtc } })
    $esp = Get-ITSetupRun -Enrolled $enrolled -Start '^CommercialOOBE_ESPProgress_Category_Started$' -Match (Get-ITPatternMatchList -Index $Context.Index -PatternId 'esp.page')
    $page = Get-ITSetupRun -Enrolled $enrolled -Start '^DevicePrepPage_AgentDownloadAndInstall_Starting$' -Match (Get-ITPatternMatchList -Index $Context.Index -PatternId 'apdp.page')

    $kind = $(if ($esp.Items.Count -and $page.Items.Count) { if ($page.Items[0].TimeUtc -gt $esp.Items[0].TimeUtc) { 'DevicePreparation' } else { 'EnrollmentStatusPage' } } elseif ($esp.Items.Count) { 'EnrollmentStatusPage' } elseif ($page.Items.Count) { 'DevicePreparation' })
    if (-not $kind) {
        if (-not $HasFlow) { return $null }
        return [pscustomobject]@{
            PSTypeName = 'IntuneTroubleshooter.SetupPhases'; Kind = $null; Status = 'NotFound'
            Reason = 'The Shell-Core event log in the package holds no record of the setup page, so how long the phases took is not known. The log keeps only its newest records: on a device in use, about the last weeks.'
            StartUtc = $null; EndUtc = $null; Seconds = $null; DeviceSeconds = $null; UserSeconds = $null; EarlierRuns = 0; Phases = @(); Unrecognised = [string[]]@()
        }
    }
    if ($kind -eq 'EnrollmentStatusPage') {
        $run = $esp
        $skipUser = $false
        foreach ($match in (Get-ITPatternMatchList -Index $Context.Index -PatternId 'reg.esp.firstsync')) { if ($match.Captures['valueName'] -eq 'SkipUserStatusPage' -and $match.Captures['value'] -match '^f{8}$') { $skipUser = $true } }
        $phases = @(Get-ITEspPhase -Items $run.Items -SkipUser $skipUser -Unknown $unknown)
    }
    else {
        $run = $page
        $phases = @(Get-ITDevicePreparationPhase -Items $run.Items -Provider (Get-ITPatternMatchList -Index $Context.Index -PatternId 'apdp.provider') -Unknown $unknown)
    }

    $span = {
        # First start to last end of the phases of these scopes, in seconds; $null when one of them has no end.
        param([string[]] $Scope)
        $list = @($phases | Where-Object { $_.Scope -in $Scope -and $null -ne $_.StartUtc })
        if ($list.Count -eq 0 -or @($list | Where-Object { $null -eq $_.EndUtc }).Count) { return $null }
        $from = @($list | Sort-Object StartUtc)[0].StartUtc
        $to = @($list | Sort-Object EndUtc)[-1].EndUtc
        [Math]::Round(($to - $from).TotalSeconds, 1)
    }
    $timed = @($phases | Where-Object { $null -ne $_.StartUtc })
    $total = & $span @('Device', 'Between', 'User')
    [pscustomobject]@{
        PSTypeName    = 'IntuneTroubleshooter.SetupPhases'
        Kind          = $kind
        Status        = 'Found'
        Reason        = $null
        StartUtc      = $(if ($timed.Count) { @($timed | Sort-Object StartUtc)[0].StartUtc })
        EndUtc        = $(if ($null -ne $total) { @($timed | Sort-Object EndUtc)[-1].EndUtc })
        Seconds       = $total
        DeviceSeconds = (& $span @('Device'))
        UserSeconds   = (& $span @('User'))
        EarlierRuns   = $run.Earlier
        Phases        = $phases
        Unrecognised  = [string[]]@($unknown | Select-Object -Unique)
    }
}

function Get-ITSetupRun {
    <#
    .SYNOPSIS
        The page records of the last setup in the log, in time order, and how many setups came before it.
    #>
    [CmdletBinding()]
    param([AllowEmptyCollection()] $Match, [AllowEmptyCollection()][datetime[]] $Enrolled = @(), [Parameter(Mandatory)][string] $Start)
    $sorted = @($Match | Where-Object { $null -ne $_ -and $_.TimeUtc -is [datetime] } | Sort-Object SortKey)
    $items = [System.Collections.Generic.List[object]]::new()
    $earlier = 0; $last = $null
    foreach ($match in $sorted) {
        $now = $match.TimeUtc
        if ($null -ne $last -and [string]$match.Captures['name'] -match $Start) {
            $new = $false
            foreach ($time in $Enrolled) { if ($time -gt $last -and $time -le $now) { $new = $true } }
            if (-not $new -and ($now - $last).TotalDays -gt 1) { $new = (@($Enrolled | Where-Object { $_ -lt $last }).Count -eq 0) }
            if ($new) { $earlier++; $items.Clear() }
        }
        $items.Add($match); $last = $now
    }
    # Records without a start (the log begins in the middle of a setup) cannot time a phase.
    if (@($items | Where-Object { [string]$_.Captures['name'] -match $Start }).Count -eq 0) { $items.Clear() }
    [pscustomobject]@{ Items = $items.ToArray(); Earlier = $earlier }
}

function New-ITSetupPhase {
    <#
    .SYNOPSIS
        One phase, or part of a phase, of setup: whose it is, its state, its times and where they come from.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Creates an in-memory object only.')]
    [CmdletBinding()]
    param([string] $Id, [string] $Label, [string] $Scope, [string] $State, $StartUtc, $EndUtc, [string] $Note, [object[]] $Parts = @(), [object[]] $Evidence = @())
    [pscustomobject]@{
        PSTypeName = 'IntuneTroubleshooter.SetupPhase'
        Id         = $Id
        Label      = $Label
        Scope      = $Scope
        State      = $State
        StartUtc   = $StartUtc
        EndUtc     = $EndUtc
        Seconds    = $(if ($null -ne $StartUtc -and $null -ne $EndUtc -and $EndUtc -ge $StartUtc) { [Math]::Round(($EndUtc - $StartUtc).TotalSeconds, 1) })
        Note       = $(if ($Note) { $Note })
        Parts      = @($Parts | Where-Object { $null -ne $_ })
        Evidence   = @($Evidence | Where-Object { $null -ne $_ })
    }
}

function Get-ITEspPhase {
    <#
    .SYNOPSIS
        The phases of the Enrollment Status Page from its milestones (see Get-ITSetupPhase).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][object[]] $Items, [bool] $SkipUser, [Parameter(Mandatory)][AllowEmptyCollection()] $Unknown)
    $defs = @(
        [pscustomobject]@{ Id = 'devicePreparation'; Category = 'DevicePreparationCategory'; Label = 'Device preparation'; Scope = 'Device' }
        [pscustomobject]@{ Id = 'deviceSetup'; Category = 'DeviceSetupCategory'; Label = 'Device setup'; Scope = 'Device' }
        [pscustomobject]@{ Id = 'accountSetup'; Category = 'AccountSetupCategory'; Label = 'Account setup'; Scope = 'User' }
    )
    $partLabel = @{ PolicyProviders = 'Policy providers (Intune Management Extension)'; Policies = 'Security policies'; Certificates = 'Certificates'; NetworkProfiles = 'Network profiles'; Applications = 'Apps' }
    $seen = @{}; $parts = @{}
    foreach ($match in $Items) {
        $name = [string]$match.Captures['name']; $value = [string]$match.Captures['value']
        if ($name -match '^CommercialOOBE_ESPProgress_Category_(?<what>\w+)$') {
            $what = $Matches['what']
            $category = $(if ($value -match '\b(?<category>\w+Category)\b') { $Matches['category'] } else { $null })
            if (-not $category -or $category -notin $defs.Category) { $Unknown.Add("Setup phase '$(Format-ITFoundValue $(if ($category) { $category } else { $value }))' ($name)"); continue }
            if (-not $seen.ContainsKey($category)) { $seen[$category] = @{ Start = $null; End = $null; Other = $null } }
            $phase = $seen[$category]
            if ($what -ceq 'Started') { if ($null -eq $phase.Start) { $phase.Start = $match } }
            elseif ($what -ceq 'Success') { if ($null -eq $phase.End) { $phase.End = $match } }
            else { $phase.Other = $match; $Unknown.Add("Result '$(Format-ITFoundValue $what)' of setup phase $category ($name)") }
        }
        elseif ($name -match '^CommercialOOBE_ESP(?<phase>DevicePreparation|DeviceSetup|AccountSetup)_(?<part>\w+?)Installation_(?<what>\w+)$') {
            $category = "$($Matches['phase'])Category"; $part = $Matches['part']; $what = $Matches['what']
            if (-not $parts.ContainsKey($category)) { $parts[$category] = [ordered]@{} }
            if (-not $parts[$category].Contains($part)) { $parts[$category][$part] = @{ Start = $null; End = $null; State = 'inProgress'; Note = $null } }
            $item = $parts[$category][$part]
            switch -CaseSensitive ($what) {
                'Started' { if ($null -eq $item.Start) { $item.Start = $match.TimeUtc }; break }
                'Succeeded' { if ($null -eq $item.End) { $item.End = $match.TimeUtc; $item.State = 'completed' }; break }
                'Skipped' { if ($null -eq $item.End) { $item.End = $match.TimeUtc; $item.State = 'skipped'; $item.Note = 'Nothing assigned.' }; break }
                'Complete' { break }   # written before the result: the wait ended
                default { $item.State = 'unrecognised'; $item.Note = "The page wrote '$(Format-ITFoundValue $what)'."; $Unknown.Add("Result '$(Format-ITFoundValue $what)' of $part ($name)") }
            }
        }
    }
    $deviceEnd = $null
    foreach ($def in $defs) {
        $phase = $seen[$def.Category]
        if ($null -eq $phase) {
            if ($def.Scope -eq 'User' -and $SkipUser) { New-ITSetupPhase -Id $def.Id -Label $def.Label -Scope $def.Scope -State 'skipped' -Note 'The Enrollment Status Page profile does not show the page to users (SkipUserStatusPage), so Windows did not track a user phase. Apps and settings for the user can still arrive after sign-in.' }
            else { New-ITSetupPhase -Id $def.Id -Label $def.Label -Scope $def.Scope -State 'noEvidence' -Note 'The log holds no record of this phase.' }
            continue
        }
        $list = @(if ($parts.ContainsKey($def.Category)) {
                foreach ($key in $parts[$def.Category].Keys) {
                    $item = $parts[$def.Category][$key]
                    New-ITSetupPhase -Id $key -Label $(if ($partLabel.ContainsKey($key)) { $partLabel[$key] } else { $key }) -Scope $def.Scope -State $item.State -StartUtc $item.Start -EndUtc $item.End -Note $item.Note
                }
            })
        $start = $(if ($null -ne $phase.Start) { $phase.Start.TimeUtc }); $end = $(if ($null -ne $phase.End) { $phase.End.TimeUtc })
        $state = $(if ($null -ne $end) { 'completed' } elseif ($null -ne $phase.Other) { 'unrecognised' } else { 'inProgress' })
        $note = $(if ($state -eq 'unrecognised') { "The page wrote '$(Format-ITFoundValue ([string]$phase.Other.Captures['name']))' at $($phase.Other.TimeUtc.ToString('yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture)) UTC, which this module does not know." }
            elseif ($state -eq 'inProgress') { 'The phase started, and the log holds no end.' })
        if ($def.Scope -eq 'User' -and $null -ne $deviceEnd -and $null -ne $start -and ($start - $deviceEnd).TotalSeconds -ge 1) {
            New-ITSetupPhase -Id 'between' -Label 'Between device and account setup' -Scope 'Between' -State 'completed' -StartUtc $deviceEnd -EndUtc $start -Note 'The rest of Windows setup, and waiting for the user to sign in.'
        }
        New-ITSetupPhase -Id $def.Id -Label $def.Label -Scope $def.Scope -State $state -StartUtc $start -EndUtc $end -Note $note -Parts $list -Evidence @(foreach ($match in $phase.Start, $phase.End, $phase.Other) { if ($null -ne $match) { New-ITAnalysisEvidence -Match $match -Link 'sharedId' } })
        if ($def.Scope -eq 'Device' -and $null -ne $end) { $deviceEnd = $end }
    }
}

function Get-ITDevicePreparationPhase {
    <#
    .SYNOPSIS
        The parts of an Autopilot device preparation run, one after the other (see Get-ITSetupPhase).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][object[]] $Items, [AllowEmptyCollection()] $Provider, [Parameter(Mandatory)][AllowEmptyCollection()] $Unknown)
    $label = @{
        StandardUserProvider = 'Standard user'; SldmProvider = 'Sync, policies, LOB and Microsoft 365 apps'; PowerShellProvisioningProvider = 'PowerShell scripts'
        ManagedInstallerProvider = 'Managed installer'; AppProvisioningProvider = 'Win32 and Store apps'
    }
    $all = [System.Collections.Generic.List[object]]::new()
    $agentStart = $null; $agentEnd = $null; $restart = $null; $final = $null; $finalState = $null; $restarted = @()
    foreach ($match in $Items) {
        $name = [string]$match.Captures['name']
        if ($null -ne $restart -and $match.TimeUtc -gt $restart.TimeUtc -and $name -cne 'DevicePrepPage_RebootDevice_InitiatingRebootTransition') {
            $all.Add((New-ITSetupPhase -Id 'restart' -Label 'Restart' -Scope 'Device' -State 'completed' -StartUtc $restart.TimeUtc -EndUtc $match.TimeUtc -Note 'From the page asking for the restart to its first record after it.' -Evidence @((New-ITAnalysisEvidence -Match $restart -Link 'eventSequence'), (New-ITAnalysisEvidence -Match $match -Link 'eventSequence'))))
            $restarted += $restart.TimeUtc; $restart = $null
        }
        switch -CaseSensitive ($name) {
            'DevicePrepPage_AgentDownloadAndInstall_Starting' { if ($null -eq $agentStart) { $agentStart = $match }; break }
            'DevicePrepPage_AgentDownloadAndInstall_Succeeded' { if ($null -eq $agentEnd) { $agentEnd = $match }; break }
            'DevicePrepPage_RebootDevice_InitiatingRebootTransition' { $restart = $match; break }
            'DevicePrepPage_AgentProvisioningProgress_ExitingWithinTimeout' { $final = $match; $finalState = $(if ([string]$match.Captures['value'] -match 'AgentProgressState of (?<state>-?\d+)') { $Matches['state'] } else { $null }); break }
        }
    }
    if ($null -eq $agentStart) {
        # Get-ITSetupRun finds the start of the run without regard to case, and the names are compared above as the page
        # writes them. A start written another way is taken as the start, and reported; without it nothing here has a
        # time to start from (reading $agentStart.TimeUtc would throw).
        foreach ($match in $Items) { if ($null -eq $agentStart -and [string]$match.Captures['name'] -match '^DevicePrepPage_AgentDownloadAndInstall_Starting$') { $agentStart = $match } }
        $Unknown.Add("Page record '$(Format-ITFoundValue ([string]$agentStart.Captures['name']))' (expected DevicePrepPage_AgentDownloadAndInstall_Starting, taken as the start of the agent install)")
    }
    $all.Add((New-ITSetupPhase -Id 'agent' -Label 'Agent install' -Scope 'Device' -State $(if ($null -ne $agentEnd) { 'completed' } else { 'inProgress' }) -StartUtc $agentStart.TimeUtc -EndUtc $(if ($null -ne $agentEnd) { $agentEnd.TimeUtc }) -Note $(if ($null -eq $agentEnd) { 'The install of the provisioning agent started, and the log holds no end.' }) -Evidence @(foreach ($match in $agentStart, $agentEnd) { if ($null -ne $match) { New-ITAnalysisEvidence -Match $match -Link 'sharedId' } })))
    foreach ($match in @($Provider | Where-Object { $null -ne $_ -and $_.TimeUtc -is [datetime] -and $_.TimeUtc -ge $agentStart.TimeUtc } | Sort-Object SortKey)) {
        $name = [string]$match.Captures['provider']; $result = [string]$match.Captures['result']; $note = $null
        $length = [timespan]::Zero
        $start = $null
        # A duration longer than the time since year 1 gives no date (the subtraction would throw): it is not a duration.
        if ([timespan]::TryParse([string]$match.Captures['duration'], [Globalization.CultureInfo]::InvariantCulture, [ref]$length) -and $length -ge [timespan]::Zero -and $length.Ticks -le $match.TimeUtc.Ticks) { $start = $match.TimeUtc - $length }
        else { $note = "Its duration '$(Format-ITFoundValue ([string]$match.Captures['duration']))' could not be read."; $Unknown.Add("Duration '$(Format-ITFoundValue ([string]$match.Captures['duration']))' of $name") }
        if (-not $label.ContainsKey($name)) { $Unknown.Add("Provisioning provider '$(Format-ITFoundValue $name)'") }
        $state = switch -CaseSensitive ($result) { 'ProvisioningComplete' { 'completed' } 'RebootRequired' { 'completed' } 'Skipped' { 'skipped' } default { 'unrecognised' } }
        if ($state -eq 'unrecognised') { $note = "The agent reported '$(Format-ITFoundValue $result)', which this module does not know."; $Unknown.Add("Result '$(Format-ITFoundValue $result)' of $name") }
        elseif ($result -ceq 'RebootRequired') { $note = 'It asked for a restart.' }
        $title = $(if ($label.ContainsKey($name)) { $label[$name] } else { $name })
        if (@($restarted | Where-Object { $_ -lt $match.TimeUtc }).Count -and @($all | Where-Object { $_.Id -ceq $name }).Count) { $title += ', after the restart' }
        $all.Add((New-ITSetupPhase -Id $name -Label $title -Scope 'Device' -State $state -StartUtc $start -EndUtc $match.TimeUtc -Note $note -Evidence @(New-ITAnalysisEvidence -Match $match -Link 'sharedId')))
    }
    $out = @($all | Sort-Object { $(if ($null -ne $_.StartUtc) { $_.StartUtc } else { $_.EndUtc }) })
    if ($null -eq $final -or $finalState -ceq '5' -or $null -ne $restart) {
        $since = @($out | Where-Object { $null -ne $_.EndUtc } | Sort-Object EndUtc)
        if (@($out | Where-Object State -EQ 'inProgress').Count -eq 0) { $out += New-ITSetupPhase -Id 'unfinished' -Label 'Not finished' -Scope 'Device' -State 'inProgress' -StartUtc $(if ($since.Count) { $since[-1].EndUtc } else { $agentStart.TimeUtc }) -Note $(if ($null -ne $restart) { 'The page asked for a restart, and the log holds nothing after it.' } else { 'The log holds no end of device preparation.' }) }
    }
    elseif ($finalState -cne '3') {
        $Unknown.Add("Agent progress state '$(Format-ITFoundValue $finalState)' at the end of device preparation")
        $out += New-ITSetupPhase -Id 'end' -Label 'End of device preparation' -Scope 'Device' -State 'unrecognised' -StartUtc $final.TimeUtc -EndUtc $final.TimeUtc -Note "The page ended with AgentProgressState '$(Format-ITFoundValue $finalState)', which this module does not know (3 is complete)." -Evidence @(New-ITAnalysisEvidence -Match $final -Link 'eventSequence')
    }
    $out
    New-ITSetupPhase -Id 'user' -Label 'User phase' -Scope 'User' -State 'notTracked' -Note 'Autopilot device preparation tracks no user phase. Apps and settings for the user arrive after sign-in.'
}
