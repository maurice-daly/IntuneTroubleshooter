function Invoke-ITAnalysis {
    <#
    .SYNOPSIS
        Analyses an open session: matches the flow patterns, follows every flow, makes findings, chooses the issues that
        matter now, and returns the analysis result (IntuneTroubleshooter.AnalysisResult, docs/adr/0022).
    .DESCRIPTION
        Every stage is isolated: a flow that cannot be evaluated is reported in Coverage.Flows (Assessed false, with the
        reason) and in Limits, and the other flows are still evaluated. Nothing from the package is run. The fact set
        (Get-ITFactSet) goes into Facts; when it cannot be made, Facts is empty and Limits says why. Its findings join
        Findings with a state (Merge-ITFactFinding), before the main issue is chosen, so they count and can be the main
        issue; a setting's fact finding tied by its evidence to the policy flow's finding for the setting is folded
        into that finding.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseLiteralInitializerForHashtable', '', Justification = 'Source names are compared without regard to case on purpose, with an explicit comparer.')]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] $Session,
        # One mode or several (their flows together); the result's Mode holds the names joined with a comma.
        [ValidateNotNullOrEmpty()][string[]] $Mode = 'All',
        $Knowledge
    )
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $startedUtc = [datetime]::UtcNow
    if ($null -eq $Knowledge) { $Knowledge = Get-ITAnalysisKnowledge }
    $limits = [System.Collections.Generic.List[string]]::new()
    foreach ($problem in $Knowledge.Problems) { $limits.Add("Analysis data: $problem") }
    $chosen = Resolve-ITAnalysisMode -Mode $Mode -Names ([string[]]@($Knowledge.Modes.Keys))
    if ($null -ne $chosen.Unknown) { throw "The mode '$($chosen.Unknown)' is not defined in AnalysisRules.json (modes: $(@($Knowledge.Modes.Keys | Sort-Object) -join ', '))." }
    $flowIds = [string[]]@(foreach ($name in $chosen.Names) { $Knowledge.Modes[$name] }) | Select-Object -Unique

    $timings = [ordered]@{}
    Write-ITStatus "Analysis 1 of 6: reading the logs, event logs and registries, and matching the flow patterns." -Kind Phase
    $index = Find-ITPatternMatch -Session $Session -Knowledge $Knowledge
    $timings['MatchMs'] = $clock.ElapsedMilliseconds
    foreach ($name in @($index.Timings.Keys)) { $timings[$name] = $index.Timings[$name] }
    foreach ($text in $index.SourceErrors) { $limits.Add($text) }

    # Coverage of every source a pattern reads.
    $coverage = New-Object System.Collections.Hashtable ([System.StringComparer]::OrdinalIgnoreCase)
    $sourceNames = [System.Collections.Generic.List[string]]::new()
    foreach ($id in $Knowledge.PatternOrder) {
        foreach ($name in $Knowledge.Patterns[$id].Source) { if ($name -and -not $sourceNames.Contains($name)) { $sourceNames.Add($name) } }
    }
    $sourceArray = $sourceNames.ToArray()
    [Array]::Sort($sourceArray, [System.StringComparer]::Ordinal)
    $sourceCoverage = @(foreach ($name in $sourceArray) {
            $status = $null
            try { foreach ($found in @(Get-ITSourceStatus -Session $Session -Name $name)) { $status = $found; break } }
            catch { $limits.Add("The status of $name could not be read: $(Format-ITFoundValue $_.Exception.GetBaseException().Message 200)") }
            $entry = [pscustomobject]@{
                PSTypeName = 'IntuneTroubleshooter.SourceCoverage'
                Name       = $name
                Present    = [bool]($null -ne $status -and $status.Present)
                Parsed     = [bool]($null -ne $status -and $status.Parsed)
                Records    = $(if ($null -ne $status) { $status.Records })
                FirstUtc   = $(if ($null -ne $status) { $status.FirstUtc })
                LastUtc    = $(if ($null -ne $status) { $status.LastUtc })
                TimeBasis  = $(if ($null -ne $status) { [string]$status.TimeBasis })
                Errors     = [string[]]@(if ($null -ne $status) { foreach ($text in $status.Errors) { Format-ITFoundValue $text 300 } })
                Warnings   = [string[]]@(if ($null -ne $status) { foreach ($text in $status.Warnings) { Format-ITFoundValue $text 300 } })
                Flows      = [string[]]@()
            }
            $coverage[$name] = $entry
            $entry
        })
    foreach ($flow in $Knowledge.Flows) {
        foreach ($step in $flow.Steps) {
            foreach ($rule in $step.Rules) {
                if ($null -eq $rule.Pattern) { continue }
                foreach ($name in $rule.Pattern.Source) {
                    $entry = $coverage[$name]
                    if ($null -ne $entry -and $entry.Flows -notcontains $flow.Id) { $entry.Flows = [string[]]@($entry.Flows + $flow.Id) }
                }
            }
        }
    }

    # The end of the evidence: the collection time when known, else the latest record of an event log or IME log.
    $evidenceEnd = $null
    if ($Session.CollectedAtUtc -is [datetime]) { $evidenceEnd = $Session.CollectedAtUtc }
    else {
        foreach ($entry in $sourceCoverage) { if ($entry.Present -and $entry.LastUtc -is [datetime] -and ($null -eq $evidenceEnd -or $entry.LastUtc -gt $evidenceEnd)) { $evidenceEnd = $entry.LastUtc } }
    }
    $context = [pscustomobject]@{
        Knowledge       = $Knowledge
        Index           = $index
        Coverage        = $coverage
        Limits          = $limits
        Stats           = @{}
        FailurePatterns = @{}
        EvidenceEndUtc  = $evidenceEnd
        # Who manages the device at collection, for the enrollment flow: it decides whether a set of enrollment events
        # that did not enroll the device was an enrollment or a certificate renewal (Get-ITEnrollmentKind).
        DeviceEnrollment = $null
        # What Windows itself said about updates at collection, and the installed drivers, for the Windows Update flow
        # (Set-ITUpdateStanding).
        Updates          = $null
        Drivers          = @()
    }
    if ($flowIds -contains 'windowsUpdate') {
        try { $context.Updates = Get-ITUpdateFact -Session $Session }
        catch { $limits.Add("The updates Windows offers could not be read: $(Format-ITFoundValue $_.Exception.GetBaseException().Message 200)") }
        try {
            $driverText = [string](Get-ITSourceData -Session $Session -Name 'Command:Pnputil')
            $context.Drivers = @(ConvertFrom-ITDriverList -Text $driverText)
            if ($driverText.Trim() -and $context.Drivers.Count -eq 0) { $limits.Add('No driver was recognised in the output of pnputil /enum-drivers, so a driver update is not compared with the installed drivers.') }
        }
        catch { $limits.Add("The installed drivers could not be read from pnputil /enum-drivers: $(Format-ITFoundValue $_.Exception.GetBaseException().Message 200)") }
    }
    if ($flowIds -contains 'enrollment') {
        try { $context.DeviceEnrollment = Get-ITIdentityEnrollment -Session $Session -Device $null -Problems ([System.Collections.Generic.List[object]]::new()) }
        catch { $limits.Add("Whether the device is enrolled could not be read for the enrollment flow: $(Format-ITFoundValue $_.Exception.GetBaseException().Message 200)") }
    }
    $clockCheck = $null
    try { $clockCheck = Set-ITImeClockCorrection -Index $index -Context $context }
    catch { $limits.Add("The IME clock check failed: $(Format-ITFoundValue $_.Exception.GetBaseException().Message 200). IME and event times are compared as written.") }

    # Instances per flow, each flow isolated.
    Write-ITStatus 'Analysis 2 of 6: following each flow (apps, scripts, policies, updates, check-in, sync, enrollment, Autopilot).' -Kind Phase
    $flowTitles = @{}
    foreach ($flow in $Knowledge.Flows) { $flowTitles[[string]$flow.Id] = [string]$flow.Title }
    $instancesByFlow = [ordered]@{}
    $flowErrors = @{}
    $sessions = $null
    foreach ($flowId in @('mdmSync') + @($Knowledge.Flows | ForEach-Object { $_.Id })) {
        if ($instancesByFlow.Contains($flowId)) { continue }
        if ($flowId -ne 'mdmSync' -and $flowIds -notcontains $flowId) { continue }
        $keyClock = [Diagnostics.Stopwatch]::StartNew()
        try {
            $found = switch ($flowId) {
                'win32App' { Get-ITWin32Instance -Context $context }
                'lobApp' { Get-ITLobInstance -Context $context }
                'platformScript' { Get-ITScriptInstance -Context $context }
                'remediation' { Get-ITRemediationInstance -Context $context }
                'cspPolicy' { Get-ITCspInstance -Context $context -Sessions $sessions }
                'compliance' { Get-ITSingleInstance -Context $context -FlowId 'compliance' -Key 'readings' -Label 'Device readings' -PatternId 'dev.wsc', 'csp.bitlocker.status' }
                'windowsUpdate' { Get-ITUpdateInstance -Context $context }
                'imeCheckIn' { Get-ITCheckInInstance -Context $context }
                'mdmSync' { Get-ITSyncInstance -Context $context }
                'enrollment' { Get-ITEnrollmentInstance -Context $context }
                'autopilotEsp' { Get-ITEspInstance -Context $context }
                'autopilotDevicePreparation' { Get-ITDevicePreparationInstance -Context $context }
                default { $limits.Add("The flow '$flowId' has no keyer in this module version; it is not assessed."); $flowErrors[$flowId] = 'No keyer in this module version.' }
            }
            $instancesByFlow[$flowId] = @($found | Where-Object { $null -ne $_ })
            if ($flowId -eq 'mdmSync' -and $instancesByFlow[$flowId].Count) { $sessions = $instancesByFlow[$flowId][0].Extra['Sessions'] }
        }
        catch {
            $message = "The flow '$flowId' could not be followed: $(Format-ITFoundValue $_.Exception.GetBaseException().Message 300)"
            $limits.Add($message)
            $flowErrors[$flowId] = $message
            $instancesByFlow[$flowId] = @()
        }
        $timings["Instances.$flowId"] = $keyClock.ElapsedMilliseconds
        $flowTitle = $flowTitles[$flowId]
        if (-not $flowTitle) { $flowTitle = $flowId }
        if ($flowErrors.ContainsKey($flowId)) { Write-ITStatus "  ${flowTitle}: not followed (see Limits in the result)." -Kind Warning }
        else { Write-ITStatus "  ${flowTitle}: $($instancesByFlow[$flowId].Count) found ($(Format-ITStatusSeconds $keyClock.ElapsedMilliseconds))." }
    }
    if ($flowIds -notcontains 'mdmSync') { $instancesByFlow.Remove('mdmSync') }
    $timings['InstancesMs'] = $clock.ElapsedMilliseconds

    # App names, from the app policy lists the IME logs (Get-ITAppNameIndex), before anything uses an app's label. In its
    # own try/catch: when they cannot be read, the apps keep their IDs as their subjects, with the reason and a limit.
    $nameClock = [Diagnostics.Stopwatch]::StartNew()
    $appNames = $null
    $appInstances = @(foreach ($flowId in 'win32App', 'lobApp') { if ($instancesByFlow.Contains($flowId)) { foreach ($instance in $instancesByFlow[$flowId]) { if ($null -ne $instance) { $instance } } } })
    if ($appInstances.Count -gt 0) {
        try { $appNames = Set-ITAppName -Instances $appInstances -Index (Get-ITAppNameIndex -Session $Session -Context $context) }
        catch {
            $message = "App names could not be read from the IME logs: $(Format-ITFoundValue $_.Exception.GetBaseException().Message 300) ($(Get-ITErrorWhere -ErrorRecord $_))"
            $limits.Add($message)
            $appNames = $null
            try { $null = Set-ITAppName -Instances $appInstances -Failure 'The app names could not be read (see Limits).' }
            catch { $limits.Add("App name reasons could not be set: $(Format-ITFoundValue $_.Exception.GetBaseException().Message 300)") }
        }
    }
    $timings['Names'] = $nameClock.ElapsedMilliseconds

    # Evaluate.
    $instanceCount = 0
    foreach ($flowId in @($instancesByFlow.Keys)) { $instanceCount += $instancesByFlow[$flowId].Count }
    Write-ITStatus "Analysis 3 of 6: working out the outcome and failing step of $instanceCount deployments and runs." -Kind Phase
    foreach ($flowId in @($instancesByFlow.Keys)) {
        $flowClock = [Diagnostics.Stopwatch]::StartNew()
        try {
            if ($flowId -eq 'win32App') { foreach ($instance in $instancesByFlow[$flowId]) { Add-ITWin32Registry -Instance $instance } }
            foreach ($instance in $instancesByFlow[$flowId]) {
                if ($instance.Attempts.Count -eq 0) { continue }
                Complete-ITFlowInstance -Instance $instance -Context $context
                if ($flowId -eq 'remediation') { Complete-ITRemediationRun -Instance $instance }
                foreach ($entry in $instance.Unrecognised) { $index.Unrecognised.Add($entry) }
            }
            if ($flowId -eq 'win32App') { foreach ($instance in $instancesByFlow[$flowId]) { if ($instance.Extra['RegistryOnly']) { Complete-ITWin32RegistryOnly -Instance $instance -Context $context } } }
            if ($flowId -eq 'windowsUpdate') {
                # Without it, every update whose latest record is a failure stays an open issue.
                try { Set-ITUpdateStanding -Instances $instancesByFlow[$flowId] -Context $context }
                catch { $limits.Add("Which update failures are still open could not be worked out: $(Format-ITFoundValue $_.Exception.GetBaseException().Message 300) ($(Get-ITErrorWhere -ErrorRecord $_))") }
            }
            $timings["Evaluate.$flowId"] = $flowClock.ElapsedMilliseconds
        }
        catch {
            $message = "The flow '$flowId' could not be evaluated: $(Format-ITFoundValue $_.Exception.GetBaseException().Message 300) ($(Get-ITErrorWhere -ErrorRecord $_))"
            $limits.Add($message)
            $flowErrors[$flowId] = $message
        }
    }
    $timings['EvaluateMs'] = $clock.ElapsedMilliseconds

    # Findings.
    Write-ITStatus 'Analysis 4 of 6: making the findings and root-cause chains.' -Kind Phase
    $findings = [System.Collections.Generic.List[object]]::new()
    foreach ($flowId in @($instancesByFlow.Keys)) {
        if ($flowErrors.ContainsKey($flowId)) { continue }
        foreach ($instance in $instancesByFlow[$flowId]) {
            try { foreach ($finding in @(Get-ITInstanceFinding -Instance $instance -Context $context)) { if ($null -ne $finding) { $finding | Add-Member -NotePropertyName Instance -NotePropertyValue $instance -Force; $findings.Add($finding) } } }
            catch { $limits.Add("Findings for $flowId '$($instance.Label)' could not be made: $(Format-ITFoundValue $_.Exception.GetBaseException().Message 300) ($(Get-ITErrorWhere -ErrorRecord $_))") }
        }
    }
    # Stable IDs: rule, then subject, then first time (ordinal).
    $findingArray = $findings.ToArray()
    if ($findingArray.Count -gt 1) {
        $keys = [string[]]@(foreach ($finding in $findingArray) { '{0}|{1}|{2}|{3}' -f $finding.Rule, $finding.InstanceKey, $(if ($finding.FirstSeenUtc) { $finding.FirstSeenUtc.ToString('o') }), $finding.Step })
        [Array]::Sort([Array]$keys, [Array]$findingArray, [System.Collections.IComparer][System.StringComparer]::Ordinal)
    }
    $counters = @{}
    foreach ($finding in $findingArray) {
        $counters[$finding.Rule] = 1 + [int]$counters[$finding.Rule]
        $finding.Id = '{0}.{1}' -f $finding.Rule, $counters[$finding.Rule]
    }
    $chains = @()
    try { $chains = @(Get-ITRootCauseChain -Findings $findingArray -Context $context) }
    catch { $limits.Add("Root-cause chains could not be made: $(Format-ITFoundValue $_.Exception.GetBaseException().Message 200)") }

    # The facts of the report headline, settings, services and network (Get-ITFactSet), apart from the flows: a failure
    # leaves Facts empty with a limit, and the analysis is still returned. Their timings differ from run to run, so they
    # go to Run.Timings ('Facts.<area>'), not into Facts.
    $facts = $null
    Write-ITStatus "Analysis 5 of 6: reading the facts ($($findingArray.Count) findings from the flows so far)." -Kind Phase
    try {
        $facts = Get-ITFactSet -Session $Session -Flow $flowIds
        # What the chosen modes leave out is said, so a missing part is never taken for missing evidence.
        if ($facts.LeftOut.Count) { $limits.Add("Left out by the mode ($($chosen.Text)): $($facts.LeftOutText). Run with -Mode All for everything.") }
        $factTimings = Get-ITPropertyValue $facts 'Timings'
        if ($null -ne $factTimings) {
            foreach ($property in $factTimings.PSObject.Properties) { $timings["Facts.$($property.Name)"] = $property.Value }
            $facts.PSObject.Properties.Remove('Timings')
        }
    }
    catch {
        $facts = $null
        $limits.Add("The facts (device, collection, settings, services, network) could not be made: $(Format-ITFoundValue $_.Exception.GetBaseException().Message 300) ($(Get-ITErrorWhere -ErrorRecord $_))")
    }
    $timings['FactsMs'] = $clock.ElapsedMilliseconds

    # The phases of Windows setup: the local administrators are placed beside them, and they go into the Autopilot view.
    $setupPhases = $null
    if ($flowIds -contains 'autopilotEsp' -or $flowIds -contains 'autopilotDevicePreparation') {
        try { $setupPhases = Get-ITSetupPhase -Context $context -HasFlow (@(@($instancesByFlow['autopilotEsp']) + @($instancesByFlow['autopilotDevicePreparation']) | Where-Object { $null -ne $_ }).Count -gt 0) }
        catch { $limits.Add("How long the setup phases took could not be worked out: $(Format-ITFoundValue $_.Exception.GetBaseException().Message 300)") }
    }

    # A failure that only the collector's registry snapshots show (Get-ITStateHistoryFinding): it can be told only here,
    # where the flows' findings and instances are known.
    if ($null -ne $facts) {
        try {
            $followed = @(foreach ($flowId in 'win32App', 'lobApp', 'platformScript') { if ($instancesByFlow.Contains($flowId)) { foreach ($instance in $instancesByFlow[$flowId]) { if ($null -ne $instance) { $instance } } } })
            $historyFindings = @(Get-ITStateHistoryFinding -History (Get-ITPropertyValue $facts 'StateHistory') -Findings $findingArray -Instances $followed -Knowledge $Knowledge)
            if ($historyFindings.Count) { $facts.Findings = [object[]]@(@($facts.Findings) + $historyFindings) }
        }
        catch { $limits.Add("Failures that only the Autopilot collector saw could not be looked for: $(Format-ITFoundValue $_.Exception.GetBaseException().Message 300) ($(Get-ITErrorWhere -ErrorRecord $_)). They are still in Facts.StateHistory.") }
        # Automatic enrollment that failed and a remote wipe Windows could not run (Get-ITIdentityEventFinding): one finding
        # for a failure the enrollment flow or the identity facts show already.
        if ($null -ne (Get-ITPropertyValue $facts 'Identity')) {
            try {
                $enrolledUtc = $null
                foreach ($match in (Get-ITPatternMatchList -Index $index -PatternId 'enr.ok')) { if ($match.TimeUtc -is [datetime] -and ($null -eq $enrolledUtc -or $match.TimeUtc -gt $enrolledUtc)) { $enrolledUtc = $match.TimeUtc } }
                $eventFindings = @(Get-ITIdentityEventFinding -Identity $facts.Identity -FactFindings @($facts.Findings) -Findings $findingArray -EnrolledUtc $enrolledUtc -LocalIdentity (Get-ITPropertyValue $facts 'LocalIdentity') -Knowledge $Knowledge)
                if ($eventFindings.Count) { $facts.Findings = [object[]]@(@($facts.Findings) + $eventFindings) }
            }
            catch { $limits.Add("The findings about automatic enrollment and a remote wipe could not be made: $(Format-ITFoundValue $_.Exception.GetBaseException().Message 300) ($(Get-ITErrorWhere -ErrorRecord $_)). The events are still in Facts.Identity.Events.") }
        }
        # Local administrators nothing explains (Get-ITLocalAdministratorFinding), beside setup and what Intune ran then.
        if ($null -ne (Get-ITPropertyValue $facts 'LocalAdministrators')) {
            try {
                $ran = @(foreach ($flowId in 'win32App', 'lobApp', 'platformScript', 'remediation') { if ($instancesByFlow.Contains($flowId)) { foreach ($instance in $instancesByFlow[$flowId]) { if ($null -ne $instance) { $instance } } } })
                $administratorFindings = @(Get-ITLocalAdministratorFinding -Administrators $facts.LocalAdministrators -Setup $setupPhases -Instances $ran)
                if ($administratorFindings.Count) { $facts.Findings = [object[]]@(@($facts.Findings) + $administratorFindings) }
            }
            catch { $limits.Add("The findings about local administrators could not be made: $(Format-ITFoundValue $_.Exception.GetBaseException().Message 300) ($(Get-ITErrorWhere -ErrorRecord $_)). The members are still in Facts.LocalAdministrators.") }
        }
        # The app content the IME log says came through Delivery Optimization, with the names the apps have by now.
        if ($null -ne $facts.DeliveryOptimization) {
            try {
                $labels = @{}
                foreach ($instance in $appInstances) { if ($instance.Key) { $labels[([string]$instance.Key).ToLowerInvariant()] = $(if ($instance.Extra['Name']) { $instance.Extra['Name'] } else { $instance.Label }) } }
                $facts.DeliveryOptimization.Apps = Get-ITDeliveryOptimizationDownload -Context $context -Name $labels
            }
            catch { $limits.Add("The app downloads through Delivery Optimization could not be worked out: $(Format-ITFoundValue $_.Exception.GetBaseException().Message 300) ($(Get-ITErrorWhere -ErrorRecord $_))") }
        }
    }

    # Fact findings join the findings here, the one place, so the command's output, the JSON and the report agree
    # (schema 0.4.0, docs/adr/0022 Fact findings): each with its state, and a setting's folded into the policy flow's
    # finding for the same setting when the evidence ties them. After the IDs and chains (fact findings have no rule
    # and no flow), before the selection (they can be the main issue). Facts.Findings stays as it was. A failure keeps
    # the flow findings as they are, with a limit.
    if ($null -ne $facts) {
        try {
            $joinedFacts = Merge-ITFactFinding -Findings $findingArray -Facts $facts -EvidenceEndUtc $evidenceEnd
            foreach ($text in $joinedFacts.Limits) { $limits.Add($text) }
            foreach ($entry in $joinedFacts.Unrecognised) { $index.Unrecognised.Add($entry) }
            # Fact findings have no flow instance, so no issue map (New-ITIssueMap gives none for a null instance).
            foreach ($finding in $joinedFacts.Findings) { if ($null -eq $finding.PSObject.Properties['Instance']) { $finding | Add-Member -NotePropertyName Instance -NotePropertyValue $null } }
            $findingArray = [object[]]$joinedFacts.Findings
        }
        catch { $limits.Add("The fact findings could not join the findings: $(Format-ITFoundValue $_.Exception.GetBaseException().Message 300) ($(Get-ITErrorWhere -ErrorRecord $_)). They are still in Facts.Findings, without a state.") }
    }
    # Chains from a cause in the device facts to the findings it may explain (causeRules), now that both are findings.
    try {
        $crossChains = @(Get-ITCrossAreaChain -Findings $findingArray -Context $context -StartNumber @($chains).Count)
        if ($crossChains.Count) { $chains = @($chains) + $crossChains }
    }
    catch { $limits.Add("The chains from the device facts could not be made: $(Format-ITFoundValue $_.Exception.GetBaseException().Message 200)") }
    $timings['FactFindingsMs'] = $clock.ElapsedMilliseconds

    # Purpose: is Autopilot part of this package's story?
    Write-ITStatus 'Analysis 6 of 6: choosing the main issue, and drawing the issue maps and the timeline.' -Kind Phase
    try { $purpose = Get-ITAnalysisPurpose -InstancesByFlow $instancesByFlow -Context $context -Mode $chosen.Names }
    catch {
        # Taken as part of the story, so that its findings can still be the main issue: nothing is hidden by a fault here.
        $purpose = [pscustomobject]@{ PSTypeName = 'IntuneTroubleshooter.AnalysisPurpose'; Autopilot = $true; Why = [string[]]@('Whether Autopilot is part of the story could not be worked out (see Limits), so it is included.'); RecentDays = $null }
        $limits.Add("Whether Autopilot is part of the story could not be worked out, so it is included: $(Format-ITFoundValue $_.Exception.GetBaseException().Message 300) ($(Get-ITErrorWhere -ErrorRecord $_))")
    }

    # Selection and issue maps.
    # Not wrapped in @(): the function returns the ordered array as one object.
    try { $ordered = Select-ITMainIssue -Findings $findingArray -Context $context -Autopilot $purpose.Autopilot }
    catch {
        $ordered = @(Get-ITFallbackOrder -Findings $findingArray)
        $limits.Add("The main issue could not be chosen by the module's rules, so the most severe finding is shown first: $(Format-ITFoundValue $_.Exception.GetBaseException().Message 300) ($(Get-ITErrorWhere -ErrorRecord $_))")
    }
    $issueMaps = $null
    $main = $null
    $heading = $null
    $basis = $null
    $stillPresent = @($ordered | Where-Object { $_.State -eq 'stillPresent' })
    $cannotTell = @($ordered | Where-Object { $_.State -eq 'cannotTell' })
    if ($stillPresent.Count) { $main = $stillPresent[0]; $heading = $main.Title; $basis = 'stillPresent' }
    elseif ($cannotTell.Count) { $main = $cannotTell[0]; $heading = "Cannot tell whether this is still present: $($main.Title)"; $basis = 'cannotTell' }
    else { $heading = 'No problems found in the available evidence'; $basis = 'noProblem' }
    $mainMap = $null
    try {
        if ($null -ne $main) { $mainMap = New-ITIssueMap -Finding $main -Instance $main.Instance -Heading $heading }
        elseif ($instancesByFlow.Contains('imeCheckIn') -and $instancesByFlow['imeCheckIn'].Count) { $mainMap = New-ITIssueMap -Instance $instancesByFlow['imeCheckIn'][0] -Heading $heading }
    }
    catch { $limits.Add("The issue map of the main issue could not be drawn: $(Format-ITFoundValue $_.Exception.GetBaseException().Message 300) ($(Get-ITErrorWhere -ErrorRecord $_))") }
    # A fact finding has no map: Main is null when it is the main issue, and it is not among Others.
    $others = @(foreach ($finding in $ordered) {
            if ($null -ne $main -and $finding.Id -eq $main.Id) { continue }
            if ($finding.State -in 'recovered', 'earlier') { continue }
            $map = $null
            try { $map = New-ITIssueMap -Finding $finding -Instance $finding.Instance -Heading $finding.Title }
            catch { $limits.Add("The issue map of $($finding.Id) could not be drawn: $(Format-ITFoundValue $_.Exception.GetBaseException().Message 300) ($(Get-ITErrorWhere -ErrorRecord $_))") }
            if ($null -ne $map) { $map }
        })
    $earlier = [string[]]@($ordered | Where-Object { $_.State -eq 'earlier' } | ForEach-Object { $_.Id })
    $recovered = [string[]]@($ordered | Where-Object { $_.State -eq 'recovered' } | ForEach-Object { $_.Id })
    $issueMaps = [pscustomobject]@{
        PSTypeName = 'IntuneTroubleshooter.IssueMaps'
        Heading    = $heading
        Basis      = $basis
        Main       = $mainMap
        Others     = $others
        # Schema 0.14.0: failures that are over, though no success followed them (Set-ITUpdateStanding).
        Earlier    = $earlier
        Recovered  = $recovered
        Order      = [string[]]@($ordered | ForEach-Object { $_.Id })
    }
    $timings['FindingsMs'] = $clock.ElapsedMilliseconds

    # Views for presentation.
    # Each instance appears once: apps under Applications, scripts under Scripts, updates under Updates, and the
    # instances of every other flow under Flows. The Autopilot flows are also drawn in full under Autopilot.
    $flowViews = [System.Collections.Generic.List[object]]::new()
    $applications = [System.Collections.Generic.List[object]]::new()
    $scripts = [System.Collections.Generic.List[object]]::new()
    $updates = [System.Collections.Generic.List[object]]::new()
    foreach ($flowId in $instancesByFlow.Keys) {
        foreach ($instance in $instancesByFlow[$flowId]) {
            if ($null -eq $instance) { continue }
            try { $view = ConvertTo-ITInstanceView -Instance $instance }
            catch { $limits.Add("$flowId '$($instance.Label)' could not be listed: $(Format-ITFoundValue $_.Exception.GetBaseException().Message 300) ($(Get-ITErrorWhere -ErrorRecord $_))"); continue }
            switch ($flowId) {
                { $_ -in 'win32App', 'lobApp' } { $applications.Add($view); break }
                { $_ -in 'platformScript', 'remediation' } { $scripts.Add($view); break }
                'windowsUpdate' { $updates.Add($view); break }
                default { $flowViews.Add($view) }
            }
        }
    }
    $flowViews = $flowViews.ToArray()
    $applications = $applications.ToArray()
    $scripts = $scripts.ToArray()
    $updates = $updates.ToArray()
    $setupMap = {
        param($Instance)
        try { New-ITIssueMap -Instance $Instance -Heading $Instance.Flow.Title }
        catch { $limits.Add("The map of the $($Instance.Flow.Title) flow could not be drawn: $(Format-ITFoundValue $_.Exception.GetBaseException().Message 300) ($(Get-ITErrorWhere -ErrorRecord $_))") }
    }
    $autopilot = [pscustomobject]@{
        PSTypeName        = 'IntuneTroubleshooter.AutopilotView'
        Included          = $purpose.Autopilot
        Esp               = @(foreach ($instance in @($instancesByFlow['autopilotEsp'])) { if ($null -ne $instance) { & $setupMap $instance } })
        DevicePreparation = @(foreach ($instance in @($instancesByFlow['autopilotDevicePreparation'])) { if ($null -ne $instance) { & $setupMap $instance } })
        Phases            = $setupPhases
    }

    $flowCoverage = @(foreach ($flow in $Knowledge.Flows) {
            $inMode = $flowIds -contains $flow.Id
            $instances = @($instancesByFlow[$flow.Id])
            $outcomes = [ordered]@{}
            foreach ($instance in $instances) { if ($null -ne $instance -and $instance.Outcome) { $outcomes[$instance.Outcome] = 1 + [int]$outcomes[$instance.Outcome] } }
            $sources = [string[]]@(foreach ($entry in $sourceCoverage) { if ($entry.Flows -contains $flow.Id) { $entry.Name } })
            $missing = [string[]]@(foreach ($entry in $sourceCoverage) { if ($entry.Flows -contains $flow.Id -and -not $entry.Present) { $entry.Name } })
            $reason = $null
            if (-not $inMode) { $reason = "Not in mode $($chosen.Text)." }
            elseif ($flowErrors.ContainsKey($flow.Id)) { $reason = $flowErrors[$flow.Id] }
            elseif (@($instances | Where-Object { $null -ne $_ }).Count -eq 0) {
                $reason = $(if ($missing.Count -eq $sources.Count) { 'None of its sources is in the package.' } else { 'No record of this flow in the package.' })
                if ($flow.Id -eq 'autopilotDevicePreparation') { $reason = 'Not a device preparation deployment (no apdp.mode True, DevicePrepPage events or PageStatus).' }
                if ($flow.Id -eq 'autopilotEsp') { $reason = 'No Enrollment Status Page records in the package.' }
            }
            [pscustomobject]@{
                PSTypeName     = 'IntuneTroubleshooter.FlowCoverage'
                Flow           = $flow.Id
                Title          = $flow.Title
                InMode         = $inMode
                Assessed       = ($inMode -and -not $flowErrors.ContainsKey($flow.Id))
                Instances      = @($instances | Where-Object { $null -ne $_ }).Count
                Outcomes       = $outcomes
                Sources        = $sources
                SourcesMissing = $missing
                Reason         = $reason
            }
        })

    # The timeline is made from every flow at once, so a value none of them stopped on must not end the analysis here.
    $timeline = @()
    try { $timeline = @(Get-ITAnalysisTimeline -InstancesByFlow $instancesByFlow -Findings $findingArray -Context $context) }
    catch { $limits.Add("The timeline could not be made: $(Format-ITFoundValue $_.Exception.GetBaseException().Message 300) ($(Get-ITErrorWhere -ErrorRecord $_))") }
    $unrecognised = @(Group-ITUnrecognised -Entries $index.Unrecognised)
    $noiseKeys = [string[]]@($index.Noise.Keys)
    [Array]::Sort($noiseKeys, [System.StringComparer]::Ordinal)
    $noise = [ordered]@{}
    foreach ($key in $noiseKeys) { $noise[$key] = [int]$index.Noise[$key] }

    $uniqueLimits = [System.Collections.Generic.List[string]]::new()
    foreach ($text in $limits) { if (-not $uniqueLimits.Contains($text)) { $uniqueLimits.Add($text) } }

    foreach ($finding in $findingArray) { $finding.PSObject.Properties.Remove('Instance') }
    $severityCounts = [ordered]@{}
    foreach ($severity in 'Critical', 'High', 'Medium', 'Low', 'Informational') { $severityCounts[$severity] = @($findingArray | Where-Object { $_.Severity -eq $severity }).Count }
    $applicationCounts = [ordered]@{}
    foreach ($view in $applications) {
        $name = $(if ($view.Outcome) { [string]$view.Outcome } else { 'NotEvaluated' })
        $applicationCounts[$name] = 1 + [int]$applicationCounts[$name]
    }
    $timings['TotalMs'] = $clock.ElapsedMilliseconds
    Write-ITStatus "Analysis finished in $(Format-ITStatusSeconds $clock.ElapsedMilliseconds): $($findingArray.Count) finding(s), $($uniqueLimits.Count) limit(s). Main issue: $heading" -Kind Success

    $packagePath = $Session.Path
    if ($Session.PSObject.Properties['Kept'] -and $Session.Kept -eq $false) { $packagePath = $null }
    [pscustomobject]@{
        PSTypeName    = 'IntuneTroubleshooter.AnalysisResult'
        SchemaVersion = $Knowledge.ResultSchemaVersion
        Module        = [pscustomobject]@{ Name = 'IntuneTroubleshooter'; Version = (Get-ITModuleManifest).Version }
        Run           = [pscustomobject]@{ StartedUtc = $startedUtc; Edition = $PSVersionTable.PSEdition; PSVersion = $PSVersionTable.PSVersion.ToString(); Timings = $timings; Note = 'Run differs between runs and editions; compare results without it.' }
        Package       = [pscustomobject]@{
            # Empty for a package New-IntuneDiagnosticPackage collected for this analysis and did not keep.
            Path           = $packagePath
            SourceType     = [string]$Session.SourceType
            CollectedAtUtc = $Session.CollectedAtUtc
            TimeZone       = $(if ($null -ne $Session.TimeZone) { [string]$Session.TimeZone.Id })
            TimeZoneSource = $(if ($null -ne $Session.TimeZone) { [string]$Session.TimeZone.Source })
            EvidenceEndUtc = $evidenceEnd
            ImeClock       = $(if ($null -ne $clockCheck) { [pscustomobject]@{ Anchors = $clockCheck.Anchors; OffsetsMinutes = $clockCheck.Offsets; CorrectedRecords = $clockCheck.Corrected } })
        }
        Facts         = $facts
        Mode          = $chosen.Text
        Purpose       = $purpose
        Summary       = [pscustomobject]@{
            Heading      = $heading
            MainFinding  = $(if ($null -ne $main) { $main.Id })
            Findings     = $severityCounts
            Applications = $applicationCounts
            Scripts      = $scripts.Count
            Unrecognised = $unrecognised.Count
            Limits       = $uniqueLimits.Count
        }
        Coverage      = [pscustomobject]@{
            Sources     = $sourceCoverage
            Flows       = $flowCoverage
            Modes       = [string[]]@($Knowledge.Modes.Keys | Sort-Object)
            NotAssessed = @($Knowledge.NotAssessed)
            AppNames    = $appNames
        }
        Findings        = $findingArray
        IssueMaps       = $issueMaps
        RootCauseChains = $chains
        Flows           = $flowViews
        Applications    = $applications
        Scripts         = $scripts
        Autopilot       = $autopilot
        Updates         = $updates
        Timeline        = $timeline
        Limits          = [string[]]$uniqueLimits.ToArray()
        Unrecognised    = $unrecognised
        Noise           = $noise
        DataVersions    = [pscustomobject]@{ IssueFlows = $Knowledge.IssueFlowsVersion; IssueFlowsStatus = $Knowledge.IssueFlowsStatus; AnalysisRules = $Knowledge.RulesVersion; ResultSchema = $Knowledge.ResultSchemaVersion }
    }
}

function Add-ITWin32Registry {
    <#
    .SYNOPSIS
        Attaches a Win32 app's registry state to its deciding attempt when the registry was written at or after that
        attempt's last log record (the registry export precedes the log copy: the later record decides, trap
        registry-before-logs). Registry-only apps get an attempt holding their registry state.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Changes an in-memory object only.')]
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Instance)
    $records = @($Instance.Extra['Registry'] | Where-Object { $null -ne $_ })
    if ($records.Count -eq 0) { return }
    if ($Instance.Extra['RegistryOnly']) {
        $attempt = New-ITFlowAttempt -Instance $Instance
        foreach ($record in $records) { if ($null -ne $record.Enforcement) { $attempt.Items.Add([pscustomobject]@{ M = $record.Enforcement; Link = 'sharedId' }) } }
        return
    }
    $work = 'w32.dl.invoked', 'w32.dl.start', 'w32.dl.state', 'w32.dl.pendingMI', 'w32.exec.invoked', 'w32.exec.state', 'w32.exhausted', 'w32.winget.exec'
    $target = $null
    for ($i = $Instance.Attempts.Count - 1; $i -ge 0 -and $null -eq $target; $i--) {
        foreach ($item in $Instance.Attempts[$i].Items) { if ($work -contains $item.M.PatternId) { $target = $Instance.Attempts[$i]; break } }
    }
    if ($null -eq $target) { $target = $Instance.Attempts[$Instance.Attempts.Count - 1] }
    $last = $null
    foreach ($item in $target.Items) { if ($null -ne $item.M.TimeUtc -and ($null -eq $last -or $item.M.TimeUtc -gt $last)) { $last = $item.M.TimeUtc } }
    foreach ($record in $records) {
        if ($null -eq $record.Enforcement -or $null -eq $record.WrittenUtc -or $null -eq $last) { continue }
        if (($last - $record.WrittenUtc).TotalMinutes -le 2) { $target.Items.Add([pscustomobject]@{ M = $record.Enforcement; Link = 'sharedId' }) }
    }
}

function Complete-ITWin32RegistryOnly {
    <#
    .SYNOPSIS
        Outcome and placement of a Win32 app known only from the registry: the enforcement state names the outcome
        (enforcementStates in AnalysisRules.json; any other value is unrecognised), and a failure is placed by its code:
        installer codes on 'Return code', 0x87D30065 on 'Content location', anything else on the flow only.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Changes an in-memory object only.')]
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Instance, [Parameter(Mandatory)] $Context)
    $records = @($Instance.Extra['Registry'] | Where-Object { $null -ne $_ -and $null -ne $_.Enforcement })
    $latest = $null
    foreach ($record in $records) { if ($null -eq $latest -or ($null -ne $record.WrittenUtc -and ($null -eq $latest.WrittenUtc -or $record.WrittenUtc -gt $latest.WrittenUtc))) { $latest = $record } }
    if ($null -eq $latest) { return }
    $state = [string]$latest.Enforcement.Captures['enforcementState']
    $code = [string]$latest.Enforcement.Captures['errorCode']
    if ($code -eq 'null') { $code = $null }
    $known = Get-ITPropertyValue $Context.Knowledge.EnforcementStates $state
    $outcome = 'NoOutcome'
    if ($null -eq $known) {
        # The value may already be listed: the step rules report a value none of them accepts (Measure-ITFlowAttempt).
        $value = Format-ITFoundValue $state
        $listed = $false
        foreach ($entry in $Instance.Unrecognised) { if ($entry.Pattern -eq 'reg.w32.enforcement' -and $entry.Field -eq 'enforcementState' -and $entry.Value -eq $value) { $listed = $true } }
        if (-not $listed) {
            $Instance.Unrecognised.Add([pscustomobject]@{ Pattern = 'reg.w32.enforcement'; Field = 'enforcementState'; Value = $value; Source = $latest.Enforcement.Source; Flow = 'win32App' })
            $Context.Index.Unrecognised.Add($Instance.Unrecognised[$Instance.Unrecognised.Count - 1])
        }
    }
    else { $outcome = [string](Get-ITPropertyValue $known 'outcome') }
    $Instance.Outcome = $outcome
    $Instance.Extra['RegistryCode'] = $code
    $Instance.Extra['RegistryWrittenUtc'] = $latest.WrittenUtc
    $Instance.Extra['RegistryWrittenText'] = $(if ($latest.WrittenUtc) { $latest.WrittenUtc.ToString('yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture) + ' UTC' } else { 'an unknown time' })
    $Instance.Extra['RegistryEvidence'] = @(New-ITAnalysisEvidence -Match $latest.Enforcement -Link 'sharedId')
    $step = $null
    if ($outcome -eq 'Failed' -and $null -ne $Instance.Deciding) {
        $stepId = $null
        $number = [long]0
        if ($code -and [long]::TryParse($code, [ref] $number)) {
            $unsigned = $number -band 0xFFFFFFFFL
            if ($unsigned -eq 0x87D30065L) { $stepId = 'content' }
            elseif (($unsigned -band 0xFFFF0000L) -eq 0x80070000L -or ($unsigned -ge 1600 -and $unsigned -le 1699) -or $unsigned -in 1641, 3010) { $stepId = 'returnCode' }
        }
        foreach ($other in $Instance.Deciding.Steps) {
            if ($other.Id -ne $stepId -and $other.State -eq 'failed') {
                $other.State = 'noEvidence'
                $other.Basis = 'none'
                $other.Note = 'The registry holds a failed state, but its code does not show at which step it failed.'
            }
        }
        $Instance.Deciding.FailingStep = $null
        if ($stepId) {
            $step = (Find-ITItemById -List $Instance.Deciding.Steps -Value $stepId)
            if ($null -ne $step) {
                $step.State = 'failed'
                $step.Basis = 'registryCode'
                $step.Code = $code
                $step.Confidence = 'Confirmed'
                $step.Note = 'Placed by the error code in the IME registry; the logs for that time are not in the package.'
                $step.Evidence = $Instance.Extra['RegistryEvidence']
                $Instance.Deciding.FailingStep = $step
            }
        }
    }
    $Instance.Extra['CurrentStep'] = $step
    $Instance.Extra['Placed'] = $false
    # registryCode: a failure placed on a step by its code. registryState: the state names the outcome (installed, in
    # progress, or a failure whose code names no step) but no step. none: the state is unknown.
    $Instance.Extra['PlacedBy'] = $(if ($null -ne $step) { 'registryCode' } elseif ($outcome -ne 'NoOutcome') { 'registryState' } else { 'none' })
}

function Complete-ITRemediationRun {
    <#
    .SYNOPSIS
        A remediation whose detection found no issue (hs.pre True) ends there: its remediation and second detection are
        skipped, not missing.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Changes an in-memory object only.')]
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Instance)
    foreach ($result in @($Instance.Results)) {
        $detect = (Find-ITItemById -List $result.Steps -Value 'detect')
        if ($null -eq $detect -or $detect.Hits.Count -eq 0) { continue }
        $last = $detect.Hits[$detect.Hits.Count - 1].Item.M
        if ($last.PatternId -ne 'hs.pre' -or $last.Captures['compliant'] -ne 'True') { continue }
        foreach ($step in $result.Steps) {
            if ($step.Id -in 'remediate', 'postDetect' -and $step.State -eq 'noEvidence') { $step.State = 'skipped'; $step.Note = 'Not needed: the detection script found no issue.' }
        }
    }
}

function Get-ITEspInstance {
    <#
    .SYNOPSIS
        Autopilot with the Enrollment Status Page: one instance when the package holds ESP records.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Context)
    $markers = 0
    foreach ($id in 'esp.page', 'ap.provider.start', 'ap.provider.ok', 'ap.app.start', 'ap.app.ok', 'reg.esp.sidecar') { $markers += (Get-ITPatternMatchList -Index $Context.Index -PatternId $id).Count }
    if ($markers -eq 0) { return $null }
    Get-ITSingleInstance -Context $Context -FlowId 'autopilotEsp' -Key 'esp' -Label 'Enrollment Status Page' -PatternId 'ap.profile.ok', 'ap.profile.fail', 'ap.network', 'enr.ok', 'ap.provider.start', 'ap.provider.ok', 'reg.esp.sidecar', 'esp.page', 'ap.app.start', 'ap.app.ok', 'reg.esp.app', 'reg.esp.firstsync', 'oobe.cxid'
}

function Get-ITDevicePreparationInstance {
    <#
    .SYNOPSIS
        Autopilot device preparation: one instance when apdp.mode is True, DevicePrepPage events exist or the registry
        holds a PageStatus (package names are not evidence, trap names-misleading).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Context)
    $applies = $false
    foreach ($match in (Get-ITPatternMatchList -Index $Context.Index -PatternId 'apdp.mode')) { if ($match.Captures['isDevicePreparation'] -eq 'True') { $applies = $true } }
    if ((Get-ITPatternMatchList -Index $Context.Index -PatternId 'apdp.page').Count -gt 0) { $applies = $true }
    foreach ($match in (Get-ITPatternMatchList -Index $Context.Index -PatternId 'apdp.reg.page')) { if ($match.Captures['valueName'] -eq 'PageStatus') { $applies = $true } }
    if (-not $applies) { return $null }
    Get-ITSingleInstance -Context $Context -FlowId 'autopilotDevicePreparation' -Key 'devicePreparation' -Label 'Autopilot device preparation' -PatternId 'enr.ok', 'apdp.page', 'apdp.begin', 'apdp.provider', 'apdp.sldmhint', 'apdp.ps.flow', 'apdp.w32.result', 'apdp.orchestrator', 'apdp.reg.page', 'oobe.cxid'
}

function Get-ITAnalysisPurpose {
    <#
    .SYNOPSIS
        Whether Autopilot is part of the story: an enrollment or an Autopilot record within purpose.autopilotRecentDays
        of the end of the evidence, a failed Autopilot flow, or -Mode Autopilot (or Setup, its other name).
    .DESCRIPTION
        The gap is rounded to a tenth of a day and never shown below zero (a record a moment after the evidence's end
        printed as "-0 days"); a gap that rounds to nothing reads "on the last day of the evidence" and adds that
        events written while the package was collected (MdmDiagnosticsTool writes Autopilot events, in Intune's
        collection too) can make the flow look recent without being device activity (owner decision, 20 December 2026).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $InstancesByFlow, [Parameter(Mandatory)] $Context, [string[]] $Mode)
    $days = [int](Get-ITPropertyValue $Context.Knowledge.Purpose 'autopilotRecentDays')
    if ($days -le 0) { $days = 7 }
    $end = $Context.EvidenceEndUtc
    $why = [System.Collections.Generic.List[string]]::new()
    foreach ($name in 'Autopilot', 'Setup') { if ($Mode -contains $name) { $why.Add("Mode $name was chosen.") } }
    foreach ($flowId in 'autopilotEsp', 'autopilotDevicePreparation', 'enrollment') {
        foreach ($instance in @($InstancesByFlow[$flowId])) {
            if ($null -eq $instance -or $null -eq $instance.Deciding) { continue }
            if ($instance.Outcome -eq 'Failed' -and $flowId -ne 'enrollment') { $why.Add("The $($instance.Flow.Title) flow failed.") }
            $last = $instance.Deciding.EndUtc
            if ($flowId -eq 'enrollment') {
                $enrolled = @($instance.Results | Where-Object { @($_.Steps | Where-Object { $_.Id -eq 'enrolled' -and $_.State -eq 'completed' }).Count -gt 0 })
                if ($enrolled.Count -eq 0) { continue }
                $last = $enrolled[-1].EndUtc
            }
            if ($null -ne $last -and $null -ne $end -and ($end - $last).TotalDays -le $days) {
                $gap = [Math]::Round([Math]::Max(0.0, ($end - $last).TotalDays), 1)
                if ($gap -eq 0) { $why.Add("$($instance.Flow.Title) records end on the last day of the evidence (within $days days). Events written while the package was collected (MdmDiagnosticsTool writes Autopilot events) can make this look recent; they are not device activity.") }
                else { $why.Add("$($instance.Flow.Title) records end $($gap.ToString([Globalization.CultureInfo]::InvariantCulture)) days before the end of the evidence (within $days days).") }
            }
        }
    }
    [pscustomobject]@{
        PSTypeName = 'IntuneTroubleshooter.AnalysisPurpose'
        Autopilot  = ($why.Count -gt 0)
        Why        = [string[]]$why.ToArray()
        RecentDays = $days
    }
}

function ConvertTo-ITInstanceView {
    <#
    .SYNOPSIS
        An instance as it goes into the result's Flows, Applications, Scripts and Updates: outcome, placement and the
        state of each step of its deciding attempt, without evidence (issue maps carry the evidence). An app (Win32,
        Store or line-of-business) also has Name, NameSource, NameReason and OtherNames after Subject (Set-ITAppName).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Instance)
    $deciding = $Instance.Deciding
    $current = $Instance.Extra['CurrentStep']
    $failing = $(if ($null -ne $deciding) { $deciding.FailingStep })
    $registryState = $null
    foreach ($record in @($Instance.Extra['Registry'])) {
        if ($null -ne $record -and $null -ne $record.PSObject.Properties['Enforcement'] -and $null -ne $record.Enforcement) { $registryState = [string]$record.Enforcement.Captures['enforcementState'] }
    }
    $view = [ordered]@{
        PSTypeName   = 'IntuneTroubleshooter.FlowInstance'
        Flow         = $Instance.Flow.Id
        Type         = $(if ($Instance.Extra['Type']) { [string]$Instance.Extra['Type'] } else { $Instance.Flow.Id })
        Key          = $Instance.Key
        Subject      = $Instance.Label
    }
    if ($Instance.Flow.Id -in 'win32App', 'lobApp', 'macApp') {
        $view['Name'] = $Instance.Extra['Name']
        $view['NameSource'] = $Instance.Extra['NameSource']
        $view['NameReason'] = $Instance.Extra['NameReason']
        $view['OtherNames'] = @($Instance.Extra['OtherNames'] | Where-Object { $null -ne $_ })
    }
    $rest = [ordered]@{
        Variant      = $(if ($null -ne $Instance.Variant) { $Instance.Variant.Id })
        Outcome      = $Instance.Outcome
        Presence     = $Instance.Presence
        PresenceWhy  = $Instance.PresenceWhy
        # Schema 0.14.0: the state in words of its own, and the key of the newer version that holds the issue.
        PresenceLabel = $Instance.PresenceLabel
        ReplacedBy   = $(if ($null -ne $Instance.Extra['Standing']) { $Instance.Extra['Standing'].ReplacedBy })
        CurrentStep  = $(if ($null -ne $current) { $current.Id })
        FailingStep  = $(if ($null -ne $failing) { $failing.Id })
        Code         = $(if ($null -ne $failing) { $failing.Code } elseif ($Instance.Extra['RegistryCode']) { $Instance.Extra['RegistryCode'] })
        Placed       = [bool]$Instance.Extra['Placed']
        PlacedBy     = $(if ($Instance.Extra['PlacedBy']) { [string]$Instance.Extra['PlacedBy'] } elseif ($Instance.Extra['Placed']) { 'steps' } else { 'none' })
        Attempts     = $Instance.Attempts.Count
        AttemptsEvaluated = @($Instance.Results).Count
        # How every attempt ended, also those not evaluated: only for the two flows whose attempts are sessions.
        AttemptOutcomes = Get-ITSessionTally -Instance $Instance
        DecidingAttempt = $(if ($null -ne $deciding) { $deciding.Index })
        FirstUtc     = $(if ($null -ne $deciding) { $deciding.StartUtc })
        LastUtc      = $(if ($null -ne $deciding) { $deciding.EndUtc } else { $Instance.Extra['RegistryWrittenUtc'] })
        Loops        = @($Instance.Loops)
        RegistryState = $registryState
        Duplicates   = [string[]]@($Instance.Extra['Duplicates'] | Where-Object { $null -ne $_ })
        Steps        = @(if ($null -ne $deciding) { foreach ($step in $deciding.Steps) { [pscustomobject]@{ Id = $step.Id; State = $step.State; Basis = $step.Basis; Confidence = $step.Confidence; Code = $step.Code; ConflictingEvidence = [bool]$step.ConflictingEvidence; FirstUtc = $step.FirstUtc; LastUtc = $step.LastUtc } } })
    }
    foreach ($entry in $rest.GetEnumerator()) { $view[$entry.Key] = $entry.Value }
    [pscustomobject]$view
}

function Get-ITSessionTally {
    <#
    .SYNOPSIS
        How the sessions of the MDM sync, the IME check-in and the check-in of a Mac's agent ended, counted over every
        attempt; nothing for other flows.
    .DESCRIPTION
        From the record that ends a session, as the flows' own steps read it (Data/IssueFlows.json). An MDM sync session
        ends with event 209: HRESULT 0x0 is Succeeded, any other is Failed. An IME check-in request succeeded when it
        has a reply (ime.req.ok), also after a retry, and failed when it has only errors or stopped without a token. A session without such a
        record is NoEnd: it was still running, or its end is not in the package.
    .OUTPUTS
        An object with Succeeded, Failed and NoEnd, or null. The check-ins of a Mac's agent (macAgentCheckIn) are counted
        by Get-ITMacAgentTally, those of a Mac with its MDM server (macMdmCheckIn) by Get-ITMacMdmTally.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Instance)
    $flowId = [string]$Instance.Flow.Id
    if ($flowId -eq 'macMdmCheckIn') { return Get-ITMacMdmTally -Instance $Instance }
    if ($flowId -eq 'macAgentCheckIn') { return Get-ITMacAgentTally -Instance $Instance }
    if ($flowId -ne 'mdmSync' -and $flowId -ne 'imeCheckIn') { return $null }
    $succeeded = 0; $failed = 0; $noEnd = 0
    foreach ($attempt in $Instance.Attempts) {
        $good = $false; $bad = $false
        foreach ($item in $attempt.Items) {
            switch ($item.M.PatternId) {
                'sync.end' { if ([string]$item.M.Captures['result'] -match '^0x0+$') { $good = $true } else { $bad = $true } }
                'ime.req.ok' { $good = $true }
                { $_ -in 'ime.req.webex', 'ime.req.noproxy', 'ime.req.dns' } { $bad = $true }
            }
        }
        if (-not $good -and -not $bad -and $flowId -eq 'imeCheckIn') { $bad = Test-ITTokenFailedLast -Items $attempt.Items }
        if ($good) { $succeeded++ } elseif ($bad) { $failed++ } else { $noEnd++ }
    }
    [pscustomobject]@{ Succeeded = $succeeded; Failed = $failed; NoEnd = $noEnd }
}

function Get-ITAnalysisTimeline {
    <#
    .SYNOPSIS
        A timeline of what the flows show: each instance's steps with their own records, at their last time. When
        there are more than limits.timelineEntries, failures and work in progress are kept first, then the newest.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $InstancesByFlow, [object[]] $Findings, [Parameter(Mandatory)] $Context)
    $limit = [int](Get-ITPropertyValue $Context.Knowledge.Limits 'timelineEntries')
    if ($limit -le 0) { $limit = 400 }
    $findingByKey = @{}
    foreach ($finding in $Findings) { $findingByKey["$($finding.Flow)|$($finding.InstanceKey)|$($finding.Step)"] = $finding.Id }
    # An older version of an update has no finding of its own when a newer version holds the issue.
    $holder = @{}
    foreach ($instance in @($InstancesByFlow['windowsUpdate'])) { if ($null -ne $instance -and $null -ne $instance.Extra['Standing'] -and $instance.Extra['Standing'].ReplacedBy) { $holder["windowsUpdate|$($instance.Key)"] = $instance.Extra['Standing'].ReplacedBy } }
    $entries = [System.Collections.Generic.List[object]]::new()
    # Each entry's place among entries of the same time: flow, subject, instance and step, so that which entries are
    # kept and their order never depend on the order the instances were found in or on the sort (regression: the two
    # editions kept different settings of the same second).
    $tieKeys = [System.Collections.Generic.List[string]]::new()
    # What the module's data says about the code of a failed step, once for each flow and code (result schema 0.13.0), so
    # that the report can explain a failed entry that has no finding. Nothing is guessed: a code the data does not know
    # has a Code and no Meaning.
    $codeParts = @{}
    $codePart = {
        param($Flow, $Code)
        $cacheKey = "$Flow|$Code"
        if (-not $codeParts.ContainsKey($cacheKey)) {
            $info = Get-ITCodeInfo -Code ([string]$Code) -Knowledge $Context.Knowledge -Flow $Flow
            $reference = $null
            $name = [string](Get-ITPropertyValue $info 'Reference')
            if ($name) {
                $found = Get-ITPropertyValue $Context.Knowledge.References $name
                if ($null -ne $found) { $reference = [pscustomobject]@{ Title = [string](Get-ITPropertyValue $found 'title'); Url = [string](Get-ITPropertyValue $found 'url') } }
            }
            $codeParts[$cacheKey] = [pscustomobject]@{ ErrorCode = (New-ITFindingCode -Info $info); Reference = $reference }
        }
        $codeParts[$cacheKey]
    }
    foreach ($flowId in $InstancesByFlow.Keys) {
        foreach ($instance in $InstancesByFlow[$flowId]) {
            if ($null -eq $instance.Deciding) { continue }
            foreach ($step in $instance.Deciding.Steps) {
                if ($step.Basis -notin 'direct', 'startedAndFollowed' -or $null -eq $step.LastUtc) { continue }
                $tieKeys.Add("$flowId|$($instance.Label)|$($instance.Key)|$($step.Id)")
                $part = $(if ($step.State -in 'failed', 'repeating' -and $null -ne $step.Code -and "$($step.Code)" -ne '') { & $codePart $flowId $step.Code } else { $null })
                $entries.Add([pscustomobject]@{
                        PSTypeName = 'IntuneTroubleshooter.TimelineEntry'
                        TimeUtc    = $step.LastUtc
                        Flow       = $flowId
                        Subject    = $instance.Label
                        Step       = $step.Id
                        StepLabel  = $step.Label
                        State      = $step.State
                        Code       = $step.Code
                        FindingId  = $findingByKey["$flowId|$(if ($holder.ContainsKey("$flowId|$($instance.Key)")) { $holder["$flowId|$($instance.Key)"] } else { $instance.Key })|$($step.Id)"]
                        Important  = ($step.State -in 'failed', 'repeating', 'inProgress')
                        # Since result schema 0.13.0: the item the entry belongs to, and for a failed step with a code what
                        # the module's data says about the code and the page it is from.
                        Key           = $instance.Key
                        ErrorCode     = $(if ($null -ne $part) { $part.ErrorCode } else { $null })
                        CodeReference = $(if ($null -ne $part) { $part.Reference } else { $null })
                    })
            }
        }
    }
    $array = $entries.ToArray()
    $ties = $tieKeys.ToArray()
    if ($array.Count -gt $limit) {
        $keys = [string[]]::new($array.Count)
        for ($i = 0; $i -lt $array.Count; $i++) {
            $keys[$i] = '{0}{1:D20}|{2}' -f $(if ($array[$i].Important) { '0' } else { '1' }), ([datetime]::MaxValue.Ticks - $array[$i].TimeUtc.Ticks), $ties[$i]
        }
        $order = [int[]](0..($array.Count - 1))
        [Array]::Sort([Array]$keys, [Array]$order, [System.Collections.IComparer][System.StringComparer]::Ordinal)
        $kept = [int[]]$order[0..($limit - 1)]
        $array = @(foreach ($i in $kept) { $array[$i] })
        $ties = [string[]]@(foreach ($i in $kept) { $ties[$i] })
        $Context.Limits.Add("The timeline holds $limit of $($entries.Count) entries: failures and work in progress first, then the newest.")
    }
    if ($array.Count -gt 1) {
        $keys = [string[]]::new($array.Count)
        for ($i = 0; $i -lt $array.Count; $i++) { $keys[$i] = '{0:D20}|{1}' -f $array[$i].TimeUtc.Ticks, $ties[$i] }
        [Array]::Sort([Array]$keys, [Array]$array, [System.Collections.IComparer][System.StringComparer]::Ordinal)
    }
    $array
}

function Group-ITUnrecognised {
    <#
    .SYNOPSIS
        Unrecognised values grouped by pattern and field, with a count and up to three examples, in ordinal order.
    #>
    [CmdletBinding()]
    param([AllowEmptyCollection()] $Entries)
    $groups = @{}
    foreach ($entry in $Entries) {
        $key = "$($entry.Pattern)|$($entry.Field)"
        $group = $groups[$key]
        if ($null -eq $group) {
            $group = [pscustomobject]@{ PSTypeName = 'IntuneTroubleshooter.UnrecognisedValue'; Pattern = [string]$entry.Pattern; Field = [string]$entry.Field; Source = [string]$entry.Source; Count = 0; Examples = ([System.Collections.Generic.List[string]]::new()) }
            $groups[$key] = $group
        }
        $group.Count++
        $value = [string]$entry.Value
        if ($group.Examples.Count -lt 3 -and -not $group.Examples.Contains($value)) { $group.Examples.Add($value) }
    }
    $keys = [string[]]@($groups.Keys)
    [Array]::Sort($keys, [System.StringComparer]::Ordinal)
    foreach ($key in $keys) {
        $group = $groups[$key]
        $examples = $group.Examples.ToArray()
        [Array]::Sort($examples, [System.StringComparer]::Ordinal)
        $group.Examples = [string[]]$examples
        $group
    }
}

function Get-ITErrorWhere {
    <#
    .SYNOPSIS
        Where in the module an error was raised: function, file name and line, from the error's script stack.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] $ErrorRecord)
    $first = ([string]$ErrorRecord.ScriptStackTrace -split "`r?`n")[0]
    # Code without a file has the name '<No file>', which GetFileName of Windows PowerShell 5.1 refuses with an error.
    if ($first -match '^at (?<function>[^,]+), (?:.*[\\/])?(?<file>[^\\/]+): line (?<line>\d+)') { return "$($Matches['function']), $($Matches['file']) line $($Matches['line'])" }
    'location unknown'
}
