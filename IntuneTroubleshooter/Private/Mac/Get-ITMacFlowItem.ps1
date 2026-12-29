# The Mac flows' compiled knowledge (Data/IssueFlowsMac.json and Data/AnalysisRulesMac.json), read on first use.
$script:ITMacAnalysisKnowledge = $null
# The flows of a Mac the engine has a keyer for (Get-ITMacSetupInstance, Get-ITMacAppInstance, Get-ITMacScriptInstance, Get-ITMacCheckInInstance,
# Get-ITMacMdmCheckInInstance, Get-ITMacComplianceInstance, Get-ITMacUpdateInstance, Get-ITMacAppUpdateInstance).
$script:ITMacFlows = 'macSetup', 'macAgentCheckIn', 'macApp', 'macScript', 'macMdmCheckIn', 'macCompliance', 'macUpdate', 'macAppUpdate'

function Get-ITMacAnalysisKnowledge {
    <#
    .SYNOPSIS
        The knowledge the engine follows a Mac's flows with: Data/IssueFlowsMac.json and Data/AnalysisRulesMac.json,
        checked and compiled by the same function as the Windows data (New-ITAnalysisKnowledge), read once per module
        load.
    .DESCRIPTION
        Reading either file is isolated. A file that cannot be read throws with the file name and the reason: the
        caller (Invoke-ITMacAnalysis) then follows no flow and says so in Limits, and the facts are still read. What is
        read but not understood disables only that pattern or rule and is listed in Problems, with the Mac file names.

        -IssueFlowsPath and -RulesPath read other copies (tests use altered ones); they are not cached.
    #>
    [CmdletBinding()]
    param(
        [string] $IssueFlowsPath,
        [string] $RulesPath,
        [switch] $Force
    )
    $default = -not $IssueFlowsPath -and -not $RulesPath
    if ($default -and -not $Force -and $null -ne $script:ITMacAnalysisKnowledge) { return $script:ITMacAnalysisKnowledge }
    if (-not $IssueFlowsPath) { $IssueFlowsPath = Join-Path -Path $script:ModuleRoot -ChildPath 'Data/IssueFlowsMac.json' }
    if (-not $RulesPath) { $RulesPath = Join-Path -Path $script:ModuleRoot -ChildPath 'Data/AnalysisRulesMac.json' }
    $documents = @{}
    foreach ($entry in @(@('IssueFlows', $IssueFlowsPath), @('AnalysisRules', $RulesPath))) {
        try { $documents[$entry[0]] = ConvertFrom-ITJson -Text ([System.IO.File]::ReadAllText($entry[1])) }
        catch { throw "The analysis data file '$($entry[1])' could not be read: $($_.Exception.GetBaseException().Message)" }
    }
    $knowledge = New-ITAnalysisKnowledge -IssueFlows $documents['IssueFlows'] -Rules $documents['AnalysisRules'] -RequiredFlow $script:ITMacFlows
    # The checks name the Windows files; these problems are about the Mac ones.
    $knowledge.Problems = [string[]]@(foreach ($problem in $knowledge.Problems) { ([string]$problem).Replace('IssueFlows.json', 'IssueFlowsMac.json').Replace('AnalysisRules.json', 'AnalysisRulesMac.json') })
    if ($default) { $script:ITMacAnalysisKnowledge = $knowledge }
    $knowledge
}

function Get-ITMacRuleNumber {
    <#
    .SYNOPSIS
        A number of a time rule in the Mac data (AnalysisRulesMac.json timeRules), or -Default when the rule or the
        value is missing, is not a number, or is outside -Minimum (exclusive) to -Maximum: a value the data gives
        wrongly never stops a flow, and never changes what a rule means.
    #>
    [CmdletBinding()]
    [OutputType([double])]
    param([AllowNull()] $Rule, [Parameter(Mandatory)][string] $Name, [Parameter(Mandatory)][double] $Default, [double] $Minimum = 0, [double] $Maximum = [double]::MaxValue)
    $value = Get-ITPropertyValue $Rule $Name
    $number = 0.0
    if ($null -eq $value -or $value -is [bool]) { return $Default }
    if (-not [double]::TryParse([string]$value, [System.Globalization.NumberStyles]::Float, [System.Globalization.CultureInfo]::InvariantCulture, [ref] $number)) { return $Default }
    if ([double]::IsNaN($number) -or $number -le $Minimum -or $number -gt $Maximum) { return $Default }
    $number
}

function Get-ITMacPatternId {
    <#
    .SYNOPSIS
        The IDs of the patterns of the Mac data that start with a prefix ('mapp.', 'mscr.', 'magt.'), in the data's
        order, so a pattern added to the data reaches its keyer without a change here.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param([Parameter(Mandatory)] $Context, [Parameter(Mandatory)][string] $Prefix)
    [string[]]@(foreach ($id in $Context.Knowledge.PatternOrder) { if (([string]$id).StartsWith($Prefix, [System.StringComparison]::Ordinal)) { [string]$id } })
}

function Get-ITMacDecidingPattern {
    <#
    .SYNOPSIS
        The patterns whose record makes an attempt of a Mac flow one that can decide the outcome (Get-ITDecidingAttempt
        takes the latest attempt that holds one, else the latest attempt).
    .DESCRIPTION
        macApp: the records of a download or an install, so that a later check-in that only finds the app does not hide
        the install that put it there, or the failure before it. macScript: the result of a run, so a run still going
        when the logs were collected does not decide. macAgentCheckIn: the policies arrived, or the check-in finished
        (failures at the end of the log that count come first: Get-ITMacAgentDecidingAttempt).
        macUpdate: a download that failed or an install, so that a new download after a failed install does not hide it.
        macAppUpdate: a download that ended or an install, so that a try that only started does not hide the failure before it.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param([Parameter(Mandatory)][string] $FlowId)
    switch ($FlowId) {
        'macApp' { return [string[]]@('mapp.plan', 'mapp.install.start', 'mapp.dl.meta', 'mapp.dl.meta.ok', 'mapp.dl.start', 'mapp.dl.attempt', 'mapp.dl.done', 'mapp.dl.fail', 'mapp.decrypt', 'mapp.required', 'mapp.pkg.start', 'mapp.dmg.start', 'mapp.pkg.ok', 'mapp.installed', 'mapp.install.fail') }
        'macScript' { return [string[]]@('mscr.result') }
        'macAgentCheckIn' { return [string[]]@('magt.fetch.done', 'magt.checkin.done') }
        'macUpdate' { return [string[]]@('mupd.dl.fail', 'mupd.apply', 'mupd.set', 'mupd.applied', 'mupd.reboot', 'mupd.list', 'mupd.receipt', 'mupd.now') }
        'macAppUpdate' { return [string[]]@('maup.done', 'maup.fail', 'maup.status', 'maup.restore', 'maup.app', 'maup.same', 'maup.now') }
    }
    [string[]]@()
}

function Get-ITMacUnrecognisedValue {
    <#
    .SYNOPSIS
        The values in the agent's records that the Mac data does not know (AnalysisRulesMac.json knownValues), one
        entry for each record and field, in the form the engine lists unrecognised values in.
    .DESCRIPTION
        The engine itself lists a value only where a step rule has a condition on it and no rule took the record.
        Most values a Mac's records carry have no such condition (the app's type, its intent, the states beside a
        failure, what a script runs as): they are shown as found, and this lists the ones the data does not know, so
        a new value is seen and never passes for a known one. A field with a condition in a rule is left to the
        engine, so that no value is counted twice.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Context)
    $knowledge = $Context.Knowledge
    if ($null -eq $Context.Index -or $null -eq $knowledge.KnownValues) { return }
    $flowOf = @{ mset = 'macSetup'; mapp = 'macApp'; mscr = 'macScript'; magt = 'macAgentCheckIn'; mchk = 'macMdmCheckIn'; mcomp = 'macCompliance'; mupd = 'macUpdate'; maup = 'macAppUpdate' }
    foreach ($patternId in @($knowledge.KnownValues.Keys)) {
        $pattern = $knowledge.Patterns[$patternId]
        $known = $knowledge.KnownValues[$patternId]
        if ($null -eq $pattern -or $null -eq $known) { continue }
        $conditioned = @{}
        foreach ($rule in @($pattern.UsedBy)) { foreach ($condition in @($rule.When)) { if ($null -ne $condition) { $conditioned[[string]$condition.Name] = $true } } }
        $fields = [string[]]@(foreach ($name in $known.Keys) { if (-not $conditioned.ContainsKey([string]$name)) { [string]$name } })
        if ($fields.Count -eq 0) { continue }
        $flowId = $flowOf[([string]$patternId).Split('.')[0]]
        foreach ($match in (Get-ITPatternMatchList -Index $Context.Index -PatternId $patternId)) {
            foreach ($name in $fields) {
                $value = $match.Captures[$name]
                if ($null -eq $value -or [string]$value -eq '') { continue }
                $value = [string]$value
                $isKnown = $false
                foreach ($entry in $known[$name]) {
                    if ($entry.StartsWith('^')) { if ($value -match $entry) { $isKnown = $true } }
                    elseif ($entry -ceq $value) { $isKnown = $true }
                }
                if (-not $isKnown) { [pscustomobject]@{ Pattern = [string]$patternId; Field = $name; Value = (Format-ITFoundValue $value); Source = $match.Source; Flow = $flowId } }
            }
        }
    }
}

function Get-ITMacAppInstance {
    <#
    .SYNOPSIS
        The apps the Intune agent of a Mac installs (DMG and unmanaged PKG): one instance per app policy ID, one attempt
        per time the agent handled the policy ('Handling app policy').
    .DESCRIPTION
        Every record of the flow carries the policy ID, so each joins its app by that ID (sharedId). The line that says
        the app's status went into a report carries the ID too, but is written after the handling it reports, sometimes
        after the next handling has started: it joins the latest handling that has ended (eventSequence).

        The log writes the app's name beside the ID in most records. The name of the latest such record is the app's
        name; other names the same ID had are kept as OtherNames. The label becomes 'Name (policy ID)', as for a
        Windows app. Type is the AppType the agent wrote (PKG or DMG; another value is kept as found and listed as
        unrecognised by Get-ITMacUnrecognisedValue).
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseLiteralInitializerForHashtable', '', Justification = 'Names are compared ordinally, so a change of case is another name; a literal is case-insensitive.')]
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Context)
    $flow = $Context.Knowledge.FlowById['macApp']
    if ($null -eq $flow) { return , @() }
    $items = Get-ITFlowItem -Context $Context -PatternId (Get-ITMacPatternId -Context $Context -Prefix 'mapp.')
    $instances = [ordered]@{}
    $names = @{}
    $unkeyed = 0
    foreach ($match in $items) {
        $policy = Get-ITGuidText ([string]$match.Captures['policyId'])
        if (-not $policy) { $unkeyed++; continue }
        $id = $match.PatternId
        $instance = $instances[$policy]
        if ($null -eq $instance) {
            $instance = New-ITFlowInstance -Flow $flow -Key $policy -KeyParts @{ policyId = $policy } -Label $policy
            $instance.Extra['PolicyId'] = $policy
            $instance.Extra['OtherNames'] = @()
            $instances[$policy] = $instance
            $names[$policy] = [System.Collections.Generic.List[object]]::new()
        }
        # A log that starts in the middle of a handling has records before the first 'Handling app policy'.
        if ($id -eq 'mapp.handle' -or $instance.Attempts.Count -eq 0) { $null = New-ITFlowAttempt -Instance $instance -OpenedBy $match }
        $target = $instance.Attempts[$instance.Attempts.Count - 1]
        $link = 'sharedId'
        if ($id -eq 'mapp.report.added') {
            for ($i = $instance.Attempts.Count - 1; $i -ge 0; $i--) { if ($instance.Attempts[$i].Closed) { $target = $instance.Attempts[$i]; break } }
            $link = 'eventSequence'
        }
        $target.Items.Add([pscustomobject]@{ M = $match; Link = $link })
        if ($id -eq 'mapp.handle.done') { $target.Closed = $true }
        if ($id -eq 'mapp.handle') {
            $instance.Extra['Type'] = [string]$match.Captures['appType']
            $instance.Extra['BundleId'] = [string]$match.Captures['bundleId']
            $instance.Extra['BundleCount'] = [string]$match.Captures['count']
            $instance.Extra['Intent'] = [string]$match.Captures['intent']
        }
        $name = [string]$match.Captures['appName']
        if ($name.Trim()) { $names[$policy].Add([pscustomobject]@{ Name = $name.Trim(); Match = $match }) }
    }
    foreach ($policy in @($instances.Keys)) {
        $instance = $instances[$policy]
        $sightings = $names[$policy]
        if ($sightings.Count -eq 0) {
            $instance.Extra['NameReason'] = 'The agent log holds no record with a name for this app policy.'
            continue
        }
        # Records are in evidence order, so the last one is the latest.
        $chosen = $sightings[$sightings.Count - 1]
        $source = { param($Sighting) [pscustomobject]@{ Source = $Sighting.Match.Source; SourceFile = $Sighting.Match.Record.SourceFile; Record = $Sighting.Match.Record.Record; TimeUtc = $Sighting.Match.TimeUtc; TimeBasis = $Sighting.Match.TimeBasis } }
        $instance.Extra['Name'] = Format-ITFoundValue $chosen.Name 300
        $instance.Extra['NameSource'] = ConvertTo-ITAppNameSource -Sighting (& $source $chosen)
        $others = New-Object System.Collections.Hashtable ([System.StringComparer]::Ordinal)
        $otherOrder = [System.Collections.Generic.List[string]]::new()
        foreach ($sighting in $sightings) {
            if ([string]::Equals($sighting.Name, $chosen.Name, [System.StringComparison]::Ordinal)) { continue }
            if (-not $others.ContainsKey($sighting.Name)) { $otherOrder.Add($sighting.Name) }
            $others[$sighting.Name] = $sighting
        }
        $otherList = @(foreach ($name in $otherOrder) { $others[$name] })
        [Array]::Reverse($otherList)
        $instance.Extra['OtherNames'] = @(foreach ($sighting in $otherList) {
                $where = & $source $sighting
                [pscustomobject]@{ Name = (Format-ITFoundValue $sighting.Name 300); Source = $where.Source; SourceFile = $where.SourceFile; Record = $where.Record; TimeUtc = $where.TimeUtc; TimeBasis = $where.TimeBasis }
            })
        $instance.Label = '{0} ({1})' -f $instance.Extra['Name'], $instance.Key
    }
    $Context.Stats['macApp.recordsWithoutPolicy'] = $unkeyed
    , @($instances.Values)
}

function Get-ITMacScriptInstance {
    <#
    .SYNOPSIS
        The shell scripts the Intune agent of a Mac runs: one instance per script policy ID, one attempt per run.
    .DESCRIPTION
        A run opens at 'Running recurring script policy', except when that line follows a retry of the same policy: the
        agent writes it again for each try of one run. 'Adding script to scheduler' is written after a run, for the next
        one, so it is kept for the next run. The line that says the result went into a report joins the latest run that
        has a result (eventSequence).

        The agent log names a script by its policy ID only, so the label is the ID. A script the log only schedules, and
        never runs, is one attempt holding that record.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Context)
    $flow = $Context.Knowledge.FlowById['macScript']
    if ($null -eq $flow) { return , @() }
    $items = Get-ITFlowItem -Context $Context -PatternId (Get-ITMacPatternId -Context $Context -Prefix 'mscr.')
    $instances = [ordered]@{}
    $pending = @{}
    $retrying = @{}
    foreach ($match in $items) {
        $policy = Get-ITGuidText ([string]$match.Captures['policyId'])
        if (-not $policy) { continue }
        $id = $match.PatternId
        $instance = $instances[$policy]
        if ($null -eq $instance) {
            $instance = New-ITFlowInstance -Flow $flow -Key $policy -KeyParts @{ policyId = $policy } -Label $policy
            $instance.Extra['PolicyId'] = $policy
            $instance.Extra['Type'] = 'Shell script'
            $instance.Extra['Advisories'] = [System.Collections.Generic.List[string]]::new()
            $instances[$policy] = $instance
        }
        if ($id -eq 'mscr.schedule') { Add-ITPendingItem -Pending $pending -Key $policy -Match $match; continue }
        if ($instance.Attempts.Count -eq 0 -or ($id -eq 'mscr.run' -and -not $retrying[$policy])) { $null = Open-ITInstanceAttempt -Instance $instance -Pending $pending -Key $policy -OpenedBy $match }
        $target = $instance.Attempts[$instance.Attempts.Count - 1]
        $link = 'sharedId'
        switch ($id) {
            'mscr.run' {
                $retrying[$policy] = $false
                $instance.Extra['Run'] = $match
            }
            'mscr.retry' { $retrying[$policy] = $true }
            'mscr.result' { $retrying[$policy] = $false }
            'mscr.advisory' {
                $advice = [string]$match.Captures['advice']
                if ($advice -and -not $instance.Extra['Advisories'].Contains($advice)) { $instance.Extra['Advisories'].Add($advice) }
            }
            'mscr.report.added' {
                for ($i = $instance.Attempts.Count - 1; $i -ge 0; $i--) { if ($instance.Attempts[$i].Closed) { $target = $instance.Attempts[$i]; break } }
                $link = 'eventSequence'
            }
        }
        $target.Items.Add([pscustomobject]@{ M = $match; Link = $link })
        if ($id -eq 'mscr.result') { $target.Closed = $true }
    }
    foreach ($policy in @($instances.Keys)) {
        $instance = $instances[$policy]
        if ($instance.Attempts.Count -eq 0 -and $null -ne $pending[$policy]) { $null = Open-ITInstanceAttempt -Instance $instance -Pending $pending -Key $policy }
    }
    , @($instances.Values)
}

function Get-ITMacInstancePresence {
    <#
    .SYNOPSIS
        Whether the failure of a Mac flow's instance is still present at collection. Get-ITInstancePresence calls it when
        the deciding attempt failed or had not ended, and no later attempt succeeded.
    .DESCRIPTION
        macApp: still present; a handling that had not ended cannot be told. macScript: still present when the failed
        run is within timeRules.scriptRecent.recentDays of the end of the evidence, else it cannot be told (the log
        keeps a few days, and a later run may not be in it). macAgentCheckIn: a failed try has its state already
        (Get-ITMacAgentStanding); a check-in that had not ended cannot be told.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Instance, [Parameter(Mandatory)] $Context)
    $deciding = $Instance.Deciding
    switch ($Instance.Flow.Id) {
        'macSetup' {
            $lastRefusal = $null
            foreach ($entry in @($Instance.Extra['Refused'])) { if ($entry.LastUtc -is [datetime] -and ($null -eq $lastRefusal -or $entry.LastUtc -gt $lastRefusal)) { $lastRefusal = $entry.LastUtc } }
            return Get-ITMacSetupPresence -LastUtc $lastRefusal -EvidenceEndUtc $Context.EvidenceEndUtc
        }
        'macMdmCheckIn' { return Get-ITMacMdmPresence -Instance $Instance -Context $Context }
        'macAgentCheckIn' { return [pscustomobject]@{ State = 'cannotTell'; Why = 'The latest check-in had not ended when the logs were collected.' } }
        'macApp' {
            if ($Instance.Outcome -eq 'InProgress') { return [pscustomobject]@{ State = 'cannotTell'; Why = 'The agent had not finished handling the app when the logs were collected.' } }
            return [pscustomobject]@{ State = 'stillPresent'; Why = 'The latest attempt to install the app failed, and no later one installed it or found it installed.' }
        }
        'macScript' {
            if ($Instance.Outcome -eq 'InProgress') { return [pscustomobject]@{ State = 'cannotTell'; Why = 'The run had not ended when the logs were collected.' } }
            $days = Get-ITMacRuleNumber -Rule (Get-ITPropertyValue $Context.Knowledge.TimeRules 'scriptRecent') -Name 'recentDays' -Default 2
            $end = $Context.EvidenceEndUtc
            if ($null -ne $deciding -and $deciding.EndUtc -is [datetime] -and $end -is [datetime] -and ($end - $deciding.EndUtc).TotalDays -gt $days) {
                return [pscustomobject]@{ State = 'cannotTell'; Why = "The latest run in the log failed more than $days days before the end of the evidence; a later run may not be in the log." }
            }
            return [pscustomobject]@{ State = 'stillPresent'; Why = 'The latest run of the script in the log ended with a failure.' }
        }
    }
    [pscustomobject]@{ State = 'cannotTell'; Why = 'No failure of this flow has been seen in a log yet, so its state is not judged.' }
}

function Format-ITMacFindingTime {
    <#
    .SYNOPSIS
        A time as a finding's text shows it: '2026-12-12 21:46 UTC', or 'an unknown time'.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] $Time)
    if ($Time -isnot [datetime]) { return 'an unknown time' }
    $Time.ToString('yyyy-MM-dd HH:mm', [Globalization.CultureInfo]::InvariantCulture) + ' UTC'
}

function Get-ITMacReinstallLoop {
    <#
    .SYNOPSIS
        Whether the agent installed a Mac app again and again (timeRules.reinstallLoop), with what the finding says
        about it; nothing when it did not.
    .DESCRIPTION
        An install is an attempt with the agent's own success record (mapp.installed with EnforcementState Success).
        A loop is minimumInstalls or more of them, in at least minimumShare of the attempts from the first of those
        installs on: an app that got a few updates is handled many more times than it is installed.

        Missing names the bundle IDs the agent wrote as NOT installed before at least half of the installs, the most
        frequent first: the log's own words for why it installed the app again. State: still present when the last
        install is within recentDays of the end of the evidence; recovered when later the agent found the app and did
        not install it; otherwise it cannot be told.
    .OUTPUTS
        An object with Count, Handled, FirstUtc, LastUtc, Missing (objects with BundleId and Count), Evidence and
        Presence, or nothing.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseLiteralInitializerForHashtable', '', Justification = 'Bundle IDs are compared ordinally; a literal is case-insensitive.')]
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Instance, [Parameter(Mandatory)] $Context)
    $rule = Get-ITPropertyValue $Context.Knowledge.TimeRules 'reinstallLoop'
    $minimum = [int][Math]::Floor((Get-ITMacRuleNumber -Rule $rule -Name 'minimumInstalls' -Default 3 -Minimum 1 -Maximum 100000))
    $share = Get-ITMacRuleNumber -Rule $rule -Name 'minimumShare' -Default 0.5 -Maximum 1
    $days = Get-ITMacRuleNumber -Rule $rule -Name 'recentDays' -Default 2
    $installs = [System.Collections.Generic.List[object]]::new()
    $handledSince = 0
    $presentAfter = 0
    foreach ($attempt in $Instance.Attempts) {
        $installed = $null
        $missing = [System.Collections.Generic.List[object]]::new()
        $notRequired = $false
        foreach ($item in $attempt.Items) {
            switch ($item.M.PatternId) {
                'mapp.installed' { if ([string]$item.M.Captures['enforcementState'] -ceq 'Success') { $installed = $item.M } }
                'mapp.detect.missing' { $missing.Add($item.M) }
                'mapp.notrequired' { $notRequired = $true }
            }
        }
        if ($null -ne $installed) { $installs.Add([pscustomobject]@{ Attempt = $attempt; Installed = $installed; Missing = $missing.ToArray() }); $presentAfter = 0 }
        elseif ($notRequired -and $installs.Count -gt 0) { $presentAfter++ }
        if ($installs.Count -gt 0) { $handledSince++ }
    }
    if ($installs.Count -lt $minimum -or $installs.Count -lt $share * $handledSince) { return }
    $first = $installs[0].Installed.TimeUtc
    $lastInstall = $installs[$installs.Count - 1]
    $last = $lastInstall.Installed.TimeUtc
    $counts = New-Object System.Collections.Hashtable ([System.StringComparer]::Ordinal)
    foreach ($install in $installs) {
        $seen = New-Object System.Collections.Hashtable ([System.StringComparer]::Ordinal)
        foreach ($match in $install.Missing) {
            $bundle = [string]$match.Captures['bundleId']
            if (-not $bundle -or $seen.ContainsKey($bundle)) { continue }
            $seen[$bundle] = $true
            $counts[$bundle] = 1 + [int]$counts[$bundle]
        }
    }
    $bundles = [string[]]@($counts.Keys)
    [Array]::Sort($bundles, [System.StringComparer]::Ordinal)
    $missingList = @(foreach ($bundle in $bundles) { if ($counts[$bundle] * 2 -ge $installs.Count) { [pscustomobject]@{ BundleId = $bundle; Count = [int]$counts[$bundle] } } })
    $missingList = @($missingList | Sort-Object -Property @{ Expression = 'Count'; Descending = $true }, @{ Expression = 'BundleId'; Descending = $false })
    $end = $Context.EvidenceEndUtc
    $presence = [pscustomobject]@{ State = 'cannotTell'; Why = 'The times of the installs or the end of the evidence are not known.' }
    if ($last -is [datetime] -and $end -is [datetime]) {
        if (($end - $last).TotalDays -le $days) { $presence = [pscustomobject]@{ State = 'stillPresent'; Why = "The last of the installs is within $days days of the end of the evidence." } }
        elseif ($presentAfter -gt 0) { $presence = [pscustomobject]@{ State = 'recovered'; Why = "After the last install the agent handled the app $presentAfter more time(s), found it installed and did not install it again." } }
        else { $presence = [pscustomobject]@{ State = 'cannotTell'; Why = "The last of the installs is more than $days days before the end of the evidence, and the log holds no later handling of the app." } }
    }
    $evidence = @(
        foreach ($match in $lastInstall.Missing) { if (@($missingList | Where-Object { $_.BundleId -ceq [string]$match.Captures['bundleId'] }).Count) { New-ITAnalysisEvidence -Match $match -Link 'sharedId' -Note 'Before the latest install.' } }
        New-ITAnalysisEvidence -Match $lastInstall.Installed -Link 'sharedId' -Note "The latest of $($installs.Count) installs."
        if ($installs.Count -gt 1) { New-ITAnalysisEvidence -Match $installs[0].Installed -Link 'sharedId' -Note 'The first of them.' }
    )
    [pscustomobject]@{ Count = $installs.Count; Handled = $handledSince; FirstUtc = $first; LastUtc = $last; Missing = $missingList; Evidence = $evidence; Presence = $presence; LastAttempt = $lastInstall.Attempt }
}

function Get-ITMacGatewayCause {
    <#
    .SYNOPSIS
        Time rule gatewayBeforeContent (AnalysisRulesMac.json timeRules): a request to the service that got no answer
        within windowSeconds before an app's content could not be fetched is a Possible cause. Nothing without such a
        record, a failure time or the rule.
    #>
    [CmdletBinding()]
    param([AllowNull()] $FailureUtc, [Parameter(Mandatory)] $Context)
    if ($FailureUtc -isnot [datetime]) { return }
    $rule = Get-ITPropertyValue $Context.Knowledge.TimeRules 'gatewayBeforeContent'
    if ($null -eq $rule) { return }
    $window = Get-ITMacRuleNumber -Rule $rule -Name 'windowSeconds' -Default 5
    $found = $null
    foreach ($match in (Get-ITPatternMatchList -Index $Context.Index -PatternId 'magt.gw.fail')) {
        if ($match.TimeUtc -isnot [datetime]) { continue }
        $seconds = ($FailureUtc - $match.TimeUtc).TotalSeconds
        if ($seconds -ge 0 -and $seconds -le $window) { $found = $match }
    }
    if ($null -eq $found) { return }
    New-ITLikelyCause -Text "A request of the agent to the Intune service got no answer at the same moment. The agent wrote: $(Format-ITFoundValue ([string]$found.Captures['error']) 200)" -Confidence 'Possible' -Basis "Time only: rule gatewayBeforeContent (a request without an answer within $window seconds before the failure; the records share no ID)" -Context $Context
}

function Get-ITMacInstanceFinding {
    <#
    .SYNOPSIS
        The findings of one evaluated instance of a Mac flow (Get-ITInstanceFinding calls it).
    .DESCRIPTION
        macApp: MAPP-001 when the deciding attempt failed, with the code and the words the agent wrote; MAPP-002 when
        the agent installed the app again and again (Get-ITMacReinstallLoop), which no record calls a failure.
        macScript: MSCR-001 when the latest run with a result ended with a failure. macAgentCheckIn: MAGT-001 when the
        tries at the end of the log all failed and that counts (Get-ITMacAgentFinding).

        A code is explained only where Microsoft's page lists it (AnalysisRulesMac.json codes); any other is shown as
        found. A script's exit code is the script's own and is never explained.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Instance, [Parameter(Mandatory)] $Context, [Parameter(Mandatory)] $Presence)
    $deciding = $Instance.Deciding
    if ($null -eq $deciding) { return }
    $knowledge = $Context.Knowledge
    $flowId = [string]$Instance.Flow.Id
    $label = $Instance.Label
    $failing = $deciding.FailingStep
    switch ($flowId) {
        'macSetup' { return Get-ITMacSetupFinding -Instance $Instance -Context $Context -Presence $Presence }
        'macMdmCheckIn' { return Get-ITMacMdmFinding -Instance $Instance -Context $Context }
        'macAgentCheckIn' { return Get-ITMacAgentFinding -Instance $Instance -Context $Context -Presence $Presence }
        'macCompliance' { return Get-ITMacComplianceFinding -Instance $Instance -Context $Context }
        'macUpdate' { return Get-ITMacUpdateFinding -Instance $Instance -Context $Context -Presence $Presence }
        'macAppUpdate' { return Get-ITMacAppUpdateFinding -Instance $Instance -Context $Context -Presence $Presence }
        'macApp' {
            if ($Instance.Outcome -eq 'Failed' -and $null -ne $failing) {
                $detail = $null
                $retry = $null
                foreach ($hit in $failing.Hits) { if ($hit.Item.M.Captures['detail']) { $detail = [string]$hit.Item.M.Captures['detail'] } }
                foreach ($attempt in $Instance.Attempts) { if ($attempt.Index -eq $deciding.Index) { foreach ($item in $attempt.Items) { if ($item.M.PatternId -eq 'mapp.retry') { $retry = $item.M } } } }
                $count = @($Instance.Results | Where-Object { $null -ne $_.FailingStep -and $_.FailingStep.State -eq 'failed' -and $_.FailingStep.Id -eq $failing.Id }).Count
                $values = @{
                    app        = $label
                    stepLabel  = $failing.Label
                    detailText = $(if ($detail) { " (the agent wrote: $(Format-ITFoundValue $detail 200))" })
                    codeText   = (Format-ITCodeText -Code $failing.Code -Knowledge $knowledge -Flow $flowId)
                    retryText  = $(if ($null -ne $retry) { " The agent then handled the app again (its record: attempt $(Format-ITFoundValue ([string]$retry.Captures['attempt'])) after $(Format-ITFoundValue ([string]$retry.Captures['delay'])) second(s))." })
                }
                $causes = [System.Collections.Generic.List[object]]::new()
                foreach ($cause in @(Get-ITCodeCause -Code $failing.Code -Context $Context -Confidence $failing.Confidence -What 'The agent wrote the code' -Flow $flowId)) { $causes.Add($cause) }
                foreach ($cause in @(Get-ITMacGatewayCause -FailureUtc $failing.LastUtc -Context $Context)) { $causes.Add($cause) }
                $times = Get-ITStepTime -Step $failing -Result $deciding
                New-ITFinding -RuleId 'MAPP-001' -Context $Context -Values $values -Instance $Instance -Step $failing -Confidence $failing.Confidence -Presence $Presence -Evidence (Get-ITStepEvidence -Step $failing) -LikelyCauses $causes.ToArray() -Occurrences ([Math]::Max(1, $count)) -FirstSeenUtc $times[0] -LastSeenUtc $times[1]
            }
            $loop = Get-ITMacReinstallLoop -Instance $Instance -Context $Context
            if ($null -ne $loop) {
                $listCount = [string]$Instance.Extra['BundleCount']
                $reason = ''
                $causes = @()
                if ($loop.Missing.Count -gt 0) {
                    $shown = @($loop.Missing | Select-Object -First 3)
                    $named = @(foreach ($entry in $shown) { "$(Format-ITFoundValue $entry.BundleId) (before $($entry.Count) of the installs)" }) -join ', '
                    $more = $(if ($loop.Missing.Count -gt $shown.Count) { ", and $($loop.Missing.Count - $shown.Count) more" } else { '' })
                    $reason = " Before installing, the agent looked for the bundle IDs the app's detection lists$(if ($listCount -match '^\d+$') { " ($listCount of them)" }) and wrote that it did not find: $named$more."
                    $causes = @(New-ITLikelyCause -Text "The app's list of included apps in Intune holds a bundle ID that the package does not put on the Mac as an app, so the agent never counts the app as installed and installs it again." -Confidence 'High confidence' -Basis "The same bundle ID was written as not installed before $($loop.Missing[0].Count) installs that each ended with success" -Reference 'macPkg' -Context $Context)
                }
                else { $reason = ' The log does not say which part of the detection made the agent install it again.' }
                $values = @{ app = $label; count = $loop.Count; handled = $loop.Handled; firstText = (Format-ITMacFindingTime $loop.FirstUtc); lastText = (Format-ITMacFindingTime $loop.LastUtc); reasonText = $reason }
                $step = Find-ITItemById -List $deciding.Steps -Value 'install'
                # No attempt failed, so the instance had no state; the loop gives it one.
                if ($Instance.Outcome -ne 'Failed') { $Instance.Presence = $loop.Presence.State; $Instance.PresenceWhy = $loop.Presence.Why }
                # The installs are a loop over attempts in which the step completed each time: kind 'completed', so
                # that the report marks the step as repeating without calling it failed.
                if ($null -ne $step) {
                    $Instance.Loops = @($Instance.Loops) + [pscustomobject]@{
                        PSTypeName = 'IntuneTroubleshooter.FlowLoop'; Kind = 'completed'; Step = $step.Id; StepLabel = $step.Label; Code = $null
                        Count = $loop.Count; FirstUtc = $loop.FirstUtc; LastUtc = $loop.LastUtc
                        Expected = 'one install; after it the agent finds the app at each check and leaves it'
                    }
                }
                New-ITFinding -RuleId 'MAPP-002' -Context $Context -Values $values -Instance $Instance -Step $step -Confidence 'High confidence' -Presence $loop.Presence -Evidence $loop.Evidence -LikelyCauses $causes -Occurrences $loop.Count -FirstSeenUtc $loop.FirstUtc -LastSeenUtc $loop.LastUtc -Code '' -Placed 'repeated step'
            }
        }
        'macScript' {
            if ($Instance.Outcome -ne 'Failed' -or $null -eq $failing) { return }
            $result = 'Failure'
            $retries = $null
            foreach ($hit in $failing.Hits) {
                if ($hit.Item.M.PatternId -ne 'mscr.result') { continue }
                if ($hit.Item.M.Captures['status']) { $result = [string]$hit.Item.M.Captures['status'] }
                $retries = [string]$hit.Item.M.Captures['retries']
            }
            $run = $Instance.Extra['Run']
            # Not named $context: PowerShell names are not case-sensitive, and that is the parameter.
            $policyText = ''
            if ($null -ne $run) { $policyText = " The policy, as the agent wrote it: ExecutionContext $(Format-ITFoundValue ([string]$run.Captures['context'])), ExecutionFrequency $(Format-ITFoundValue ([string]$run.Captures['frequency'])), RetryCount $(Format-ITFoundValue ([string]$run.Captures['retryCount']))." }
            $advisories = @($Instance.Extra['Advisories'] | Where-Object { $_ })
            $count = @($Instance.Results | Where-Object { $null -ne $_.FailingStep -and $_.FailingStep.State -eq 'failed' }).Count
            $values = @{
                script       = $label
                result       = (Format-ITFoundValue $result)
                exitCode     = $(if ("$($failing.Code)" -ne '') { [string]$failing.Code } else { 'not recorded' })
                retryText    = $(if ($retries -match '^[0-9]{1,9}$' -and [int]$retries -gt 0) { ", after $retries retries" })
                contextText  = $policyText
                advisoryText = $(if ($advisories.Count) { " The agent also wrote an advisory about the script: $(@($advisories | ForEach-Object { Format-ITFoundValue $_ }) -join '; ')." })
            }
            $times = Get-ITStepTime -Step $failing -Result $deciding
            return New-ITFinding -RuleId 'MSCR-001' -Context $Context -Values $values -Instance $Instance -Step $failing -Confidence $failing.Confidence -Presence $Presence -Evidence (Get-ITStepEvidence -Step $failing) -Occurrences ([Math]::Max(1, $count)) -FirstSeenUtc $times[0] -LastSeenUtc $times[1]
        }
    }
}
