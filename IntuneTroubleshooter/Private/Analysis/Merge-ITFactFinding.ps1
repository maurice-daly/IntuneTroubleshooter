function Merge-ITFactFinding {
    <#
    .SYNOPSIS
        Joins the fact findings (Facts.Findings: settings that failed or were not applied, services disabled or not
        running, the Autopilot registration's tenant and TPM, sign-ins and joins Microsoft Entra ID did not accept,
        BitLocker recovery keys that were not saved and drives it could not be turned on for, a joined device that is not
        enrolled in Intune or has a wrong MDM address, local administrators nothing explains, failures only the Autopilot
        collector saw) to the analysis findings, each with a state from its own evidence, and folds a setting's fact
        finding into the policy flow's finding for the same setting when the evidence ties the two (owner decision of
        20 December 2026, docs/adr/0022-analysis-engine.md, Fact findings).
    .DESCRIPTION
        State: Get-ITFactFindingState, in the flows' vocabulary (stillPresent, recovered, cannotTell), from the evidence
        only.

        De-duplication. A setting's fact finding and a cspPolicy finding are one finding when all of these hold:
        1. the flow finding's InstanceKey (Area/Setting, from a Policy CSP URI or from the 8xx event fields) is the
           fact finding's Area/Setting (ordinal, ignoring case);
        2. that fact finding is the only one for the Area/Setting: the flow keys a setting without its scope, so with
           fact findings for two scopes (the device and a user, or two users) it cannot say which one it is;
        3. at least one event record of the flow finding's evidence is one of the setting's own events (the same record
           number, and the same time when both have one).
        The flow finding is kept (it has the flow, the issue map and the state). It takes the fact finding's evidence,
        likely causes and references it does not have yet, the category and the setting, and lists the fact finding's
        ID in FactFindings, so it is counted once. Every other fact finding joins as a finding of its own (Origin Facts,
        no flow, Placed 'cannot be placed', FactFindings holding its own fact ID). A match that cannot be made reliably
        (rule 2 or 3 fails) leaves two findings, and Limits says which and why.

        Each fact finding is joined in its own try/catch: one that cannot be joined is named in Limits and stays only in
        Facts.Findings. A value the state rules do not know gives cannotTell with the value quoted, and an entry in
        Unrecognised (Pattern 'facts.finding').
    .OUTPUTS
        An object with Findings (the analysis findings, then the fact findings that joined on their own, in the fact
        set's order), Joined (fact findings added as findings), Merged (folded into a flow finding), Limits and
        Unrecognised.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]] $Findings,
        [AllowNull()] $Facts,
        $EvidenceEndUtc
    )
    $limits = [System.Collections.Generic.List[string]]::new()
    $unrecognised = [System.Collections.Generic.List[object]]::new()
    $all = [System.Collections.Generic.List[object]]::new()
    foreach ($item in $Findings) { if ($null -ne $item) { $all.Add($item) } }
    $joined = 0
    $merged = 0
    $done = { [pscustomobject]@{ Findings = $all.ToArray(); Joined = $joined; Merged = $merged; Limits = [string[]]$limits.ToArray(); Unrecognised = $unrecognised.ToArray() } }
    if ($null -eq $Facts) { return & $done }
    $property = $Facts.PSObject.Properties['Findings']
    if ($null -eq $property) {
        $limits.Add('The fact set has no Findings, so no fact finding could join the findings.')
        return & $done
    }
    $factList = @(foreach ($item in @($property.Value)) { if ($null -ne $item) { $item } })
    if ($factList.Count -eq 0) { return & $done }

    # The IDs in use, so a fact finding's ID never clashes with another finding's (two scopes of one setting share
    # theirs in Facts.Findings).
    $used = New-Object System.Collections.Hashtable ([System.StringComparer]::Ordinal)
    foreach ($item in $all) { $used[[string](Get-ITPropertyValue $item 'Id')] = $true }

    # Policy flow findings by setting, and the number of settings' fact findings per Area/Setting.
    $ignoreCase = [System.StringComparer]::OrdinalIgnoreCase
    $flowByKey = New-Object 'System.Collections.Generic.Dictionary[string,object]' ($ignoreCase)
    foreach ($item in $all) {
        if ([string](Get-ITPropertyValue $item 'Flow') -ne 'cspPolicy') { continue }
        $key = [string](Get-ITPropertyValue $item 'InstanceKey')
        if (-not $key) { continue }
        $list = $null
        if (-not $flowByKey.TryGetValue($key, [ref] $list)) { $list = [System.Collections.Generic.List[object]]::new(); $flowByKey[$key] = $list }
        $list.Add($item)
    }
    $perKey = New-Object System.Collections.Hashtable ($ignoreCase)
    foreach ($fact in $factList) {
        $key = Get-ITFactSettingKey -Fact $fact
        if ($key) { $perKey[$key] = 1 + [int]$perKey[$key] }
    }

    $ambiguous = [ordered]@{}
    $unlinked = [ordered]@{}
    foreach ($fact in $factList) {
        $factId = [string](Get-ITPropertyValue $fact 'Id')
        try {
            $state = Get-ITFactFindingState -Fact $fact -Facts $Facts -EvidenceEndUtc $EvidenceEndUtc
            foreach ($entry in $state.Unrecognised) { $unrecognised.Add($entry) }
            $target = $null
            $key = Get-ITFactSettingKey -Fact $fact
            $candidates = $null
            if ($key -and $flowByKey.TryGetValue($key, [ref] $candidates)) {
                $names = (@(foreach ($candidate in $candidates) { [string]$candidate.Id })) -join ', '
                if ([int]$perKey[$key] -gt 1) { $ambiguous[$key] = "$key ($($perKey[$key]) scopes; $names)" }
                elseif ($candidates.Count -ne 1) { $ambiguous[$key] = "$key ($names)" }
                elseif (Test-ITFactSharedEvent -Fact $fact -Finding $candidates[0]) { $target = $candidates[0] }
                else { $unlinked[$key] = "$key ($names)" }
            }
            if ($null -ne $target) {
                Add-ITFactToFinding -Target $target -Fact $fact
                $merged++
            }
            else {
                $id = $factId
                if (-not $id) { $id = 'Fact' }
                if ($used.ContainsKey($id)) {
                    $number = 2
                    while ($used.ContainsKey("$id.$number")) { $number++ }
                    $id = "$id.$number"
                }
                $made = ConvertTo-ITFactAnalysisFinding -Fact $fact -State $state -Id $id -Facts $Facts
                $used[$id] = $true
                $all.Add($made)
                $joined++
            }
        }
        catch {
            $limits.Add("The fact finding '$(Format-ITFoundValue $factId)' could not join the findings: $(Format-ITFoundValue $_.Exception.GetBaseException().Message 300). It is still in Facts.Findings, without a state.")
        }
    }
    $listed = {
        param($Table)
        $items = @($Table.Values)
        $text = ($items | Select-Object -First 5) -join '; '
        if ($items.Count -gt 5) { $text += "; and $($items.Count - 5) more" }
        $text
    }
    if ($ambiguous.Count) {
        $limits.Add("$($ambiguous.Count) setting(s) have more than one fact finding (one per scope) and a policy flow finding, which names no scope, so which fact finding it is cannot be told; they are not merged: $(& $listed $ambiguous).")
    }
    if ($unlinked.Count) {
        $limits.Add("$($unlinked.Count) setting(s) have a fact finding and a policy flow finding that share no event record, so they are not merged: $(& $listed $unlinked).")
    }
    & $done
}

function Get-ITFactSettingKey {
    <#
    .SYNOPSIS
        Area/Setting of a setting's fact finding (Category Configuration with a setting record), or nothing.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] $Fact)
    if ([string](Get-ITPropertyValue $Fact 'Category') -ne 'Configuration') { return }
    $setting = Get-ITPropertyValue $Fact 'Setting'
    $area = [string](Get-ITPropertyValue $setting 'Area')
    $name = [string](Get-ITPropertyValue $setting 'Setting')
    if ($area -and $name) { return "$area/$name" }
}

function ConvertTo-ITEvidenceRecord {
    <#
    .SYNOPSIS
        An evidence record number as a long, or nothing when it is not a number (a registry path, for example). A plain
        function, as the per-record helpers are (docs/DEVELOPING.md): it runs once per event and evidence record.
    #>
    param($Value)
    if ($Value -is [int] -or $Value -is [long] -or $Value -is [uint32] -or $Value -is [int16] -or $Value -is [uint16] -or $Value -is [byte]) { return [long]$Value }
    $number = [long]0
    if ($Value -is [string] -and $Value -match '^\d{1,18}$' -and [long]::TryParse($Value, [ref] $number)) { return $number }
}

function Test-ITFactSharedEvent {
    <#
    .SYNOPSIS
        Whether a flow finding's evidence holds one of a setting's own events: the same record number and, when both
        have a time, the same time.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([Parameter(Mandatory)] $Fact, [Parameter(Mandatory)] $Finding)
    $setting = Get-ITPropertyValue $Fact 'Setting'
    $times = @{}
    foreach ($entry in @(Get-ITPropertyList $setting 'Events')) {
        if ($null -eq $entry) { continue }
        $record = ConvertTo-ITEvidenceRecord (Get-ITPropertyValue $entry 'Record')
        if ($null -eq $record) { continue }
        $time = Get-ITPropertyValue $entry 'TimeUtc'
        if (-not $times.ContainsKey($record)) { $times[$record] = [System.Collections.Generic.List[object]]::new() }
        $times[$record].Add($time)
    }
    if ($times.Count -eq 0) { return $false }
    foreach ($evidence in @(Get-ITPropertyList $Finding 'Evidence')) {
        if ($null -eq $evidence) { continue }
        $record = ConvertTo-ITEvidenceRecord (Get-ITPropertyValue $evidence 'Record')
        if ($null -eq $record -or -not $times.ContainsKey($record)) { continue }
        $time = Get-ITPropertyValue $evidence 'TimeUtc'
        if ($null -eq $time) { $time = Get-ITPropertyValue $evidence 'Timestamp' }
        foreach ($factTime in $times[$record]) {
            if ($time -isnot [datetime] -or $factTime -isnot [datetime] -or $time.Ticks -eq $factTime.Ticks) { return $true }
        }
    }
    $false
}

function New-ITFactState {
    <#
    .SYNOPSIS
        A fact finding's state, with its reason, times, occurrences and the values the rules did not recognise.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Creates an in-memory object only.')]
    [CmdletBinding()]
    param([Parameter(Mandatory)][string] $State, [Parameter(Mandatory)][string] $Why, $FirstSeenUtc, $LastSeenUtc, $Occurrences, [object[]] $Unrecognised = @())
    # Only times are kept as times: the selection sorts on LastSeenUtc.
    [pscustomobject]@{
        State        = $State
        Why          = $Why
        FirstSeenUtc = $(if ($FirstSeenUtc -is [datetime]) { $FirstSeenUtc } else { $null })
        LastSeenUtc  = $(if ($LastSeenUtc -is [datetime]) { $LastSeenUtc } else { $null })
        Occurrences  = $(if ($null -ne $Occurrences) { [int]$Occurrences } else { $null })
        Unrecognised = @($Unrecognised | Where-Object { $null -ne $_ })
    }
}

function Get-ITFactFindingState {
    <#
    .SYNOPSIS
        The state of a fact finding (stillPresent, recovered or cannotTell) from its own evidence, with the reason, and
        the first and last time and occurrences where the evidence has them. Never guessed.
    .DESCRIPTION
        A setting that failed or was not applied (Category Configuration), from the setting record's latest event in the
        Admin log (LatestEvent: the last failure, successful set or removal in file order) and the policy store at
        collection:
        - recovered: a successful set is recorded after the last failure. When the store still marks the setting
          _Dirty at collection the two disagree, so it is cannotTell.
        - stillPresent: the latest event is a failure and the store at collection confirms the setting is not in force:
          it is not in the store (Not applied) or marked _Dirty with a winning provider (stored but not enforced).
        - stillPresent too when the latest event is a failure of a setting the store holds, if the failures repeat and
          the last one is within one re-application period (the median gap between its failed attempts, times 1.5) of
          the end of the evidence. This is the policy flow's presence rule (IssueFlows.json, cspPolicy), so the same
          evidence reads the same from the flow and from the facts.
        - cannotTell otherwise, with the reason: one failed attempt and nothing after it (most settings are applied once
          and not logged again), failures that stopped before the last period, a removal after the failure, or no event
          at all (only the store's _Dirty mark, whose meaning Microsoft does not document).
        A service (Category Services), from the services list taken at collection (WMI or msinfo32): Disabled,
        NotRunning and NotListed (absent from a complete list) are stillPresent at collection; Unrecognised (a state or
        start mode Win32_Service does not document) is cannotTell.
        An Autopilot finding (Category Autopilot), from the Autopilot facts (Facts.Autopilot), each one snapshot taken
        during the collection: Autopilot.TenantMismatch is stillPresent while the tenant comparison is Differ,
        Autopilot.TpmAttestationNotReady while TpmHliInfo_Output.txt gives a reason (Get-ITTpmAttestationGap),
        Autopilot.ProfileNotDownloaded while the profile download state is Failed, and Autopilot.JoinTypeMismatch while
        the join type comparison is Differ; anything else is cannotTell.
        A failure only the Autopilot collector saw (Category StateHistory, Get-ITStateHistoryFinding), from
        Facts.StateHistory: recovered when every item of the app or script that failed has a finished last state;
        anything else is cannotTell.
        A Microsoft Entra ID finding (Category Entra), from Facts.Entra: a failed join is recovered when the device is joined at
        collection (dsregcmd /status) or, when that is not known, when a later event says a join succeeded, and stillPresent
        when it is not joined. A sign-in or token error is stillPresent when it repeats and the last one is within one period
        of the end of the evidence (Measure-ITRepeat); anything else is cannotTell, because a sign-in that succeeds is not
        logged there.
        A BitLocker finding (Category BitLocker), from Facts.BitLocker: a recovery key that was not saved is stillPresent when
        the whole log was read, because Windows logs a success there too and none follows; cannotTell when the log was read only
        in part. A failure to turn BitLocker on is stillPresent when it repeats and the last one is within one period of the end
        of the evidence (Measure-ITRepeat). When the package says how the drive was at collection, that decides: recovered when it was
        encrypted and protected, stillPresent when it was not encrypted. Anything else is cannotTell, because no documented event
        says that a drive was encrypted. A policy from Intune that Windows did not put to work ('policy|notApplied') is one snapshot:
        stillPresent.
        An Identity finding (Category Identity), from Facts.Identity, is one snapshot at collection: stillPresent, or
        cannotTell when the device joined so shortly before that enrollment may not have finished.
        A remote wipe that failed (Category DeviceActions), from Facts.Identity.Events, is stillPresent: the package comes from
        a device that was not wiped.
        A finding about a certificate (Category Certificates), from Facts.LocalIdentity.Certificates, is one snapshot at the
        time the list was read on the device: stillPresent.
        A finding about where updates come from (Category UpdateSource), from Facts.Updates, is one snapshot of the policies on the
        device: stillPresent.

        A finding about a Mac's enrollment or Platform SSO (Category Identity when the identity facts are a Mac's, or
        PlatformSso) is one snapshot at collection: stillPresent. So are FileVault and Protection (a Mac's Security facts).
        So is an Intune agent that does not run (Category Agent), from Facts.Agent, unless its log shows it at work just before the
        collection: then it is cannotTell (Get-ITMacAgentRunState).
        A finding about the profiles installed on a Mac (Category Profiles), from Facts.Settings, is one snapshot at
        collection: stillPresent. One about a profile the Mac refuses (Category RefusedProfiles), from Facts.Setup, is stillPresent when
        the last refusal is within two days of the end of the evidence, else cannotTell (Get-ITMacSetupPresence).
        One about an error of single sign-on in a Mac's logs (Category SsoErrors), from Facts.Identity.SsoErrors, is
        stillPresent when it repeats and the last one is within one period of the end of the evidence (Measure-ITRepeat),
        else cannotTell: these logs do not say that signing in works again.

        A finding about a local administrator (Category LocalAdministrators), from Facts.LocalAdministrators, is one snapshot
        too: stillPresent, or cannotTell while Windows setup was not finished, when policies can still be on their way.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Fact, [AllowNull()] $Facts, $EvidenceEndUtc)
    $category = [string](Get-ITPropertyValue $Fact 'Category')
    $id = [string](Get-ITPropertyValue $Fact 'Id')
    $culture = [Globalization.CultureInfo]::InvariantCulture
    $at = { param($Time) if ($Time -is [datetime]) { ' at ' + $Time.ToString('yyyy-MM-dd HH:mm:ss', $culture) + ' UTC' } else { '' } }
    $unknown = { param([string] $Field, $Value) [pscustomobject]@{ Pattern = 'facts.finding'; Field = $Field; Value = (Format-ITFoundValue $Value); Source = "Facts.Findings ($(Format-ITFoundValue $id))"; Flow = $null } }
    if ($category -eq 'Configuration') {
        $setting = Get-ITPropertyValue $Fact 'Setting'
        if ($null -eq $setting) { return New-ITFactState -State 'cannotTell' -Why 'The finding holds no setting record, so its state cannot be told.' -Unrecognised @(& $unknown 'Setting' '(missing)') }
        $result = [string](Get-ITPropertyValue $setting 'Result')
        $failureCount = [int](Get-ITPropertyValue $setting 'FailureCount')
        $first = Get-ITPropertyValue $setting 'FirstFailureUtc'
        $last = Get-ITPropertyValue $setting 'LastFailureUtc'
        $occurrences = $(if ($failureCount -gt 0) { [int](Get-ITPropertyValue $setting 'AttemptCount') } else { $null })
        $dirty = [int](Get-ITPropertyValue $setting 'Rule') -eq 1
        $latest = Get-ITPropertyValue $setting 'LatestEvent'
        $state = { param([string] $State, [string] $Why, [object[]] $Values = @()) New-ITFactState -State $State -Why $Why -FirstSeenUtc $first -LastSeenUtc $last -Occurrences $occurrences -Unrecognised $Values }
        if ($result -ne 'Failed' -and $result -ne 'Not applied') {
            return & $state 'cannotTell' "The setting's result '$(Format-ITFoundValue $result)' is not one a fact finding is made for (Failed, Not applied), so its state cannot be told." @(& $unknown 'Result' $result)
        }
        if ($null -eq $latest) {
            if ($failureCount -gt 0) { return & $state 'cannotTell' "The setting record has $failureCount failure event(s) but does not say which event came last, so its state cannot be told." @(& $unknown 'LatestEvent' '(missing)') }
            $logText = [string](Get-ITPropertyValue $setting 'LastSetText')
            $why = 'No attempt to apply the setting is recorded'
            if ($logText) { $why += ': ' + $logText.Substring(0, 1).ToLowerInvariant() + $logText.Substring(1) }
            if ($dirty) { $why += ". The finding rests on the policy store's _Dirty mark at collection, whose meaning Microsoft does not document." }
            else { $why += ', so its state cannot be told.' }
            return & $state 'cannotTell' $why
        }
        $kind = [string](Get-ITPropertyValue $latest 'Kind')
        $eventText = "event $(Get-ITPropertyValue $latest 'EventId')$(& $at (Get-ITPropertyValue $latest 'TimeUtc'))"
        switch ($kind) {
            'Set' {
                if ($dirty) { return & $state 'cannotTell' "A successful set ($eventText) is recorded after the last failure, but the policy store still marks the setting _Dirty at collection, so the two disagree." }
                return & $state 'recovered' "A successful set ($eventText) is recorded after the last failure."
            }
            'Delete' { return & $state 'cannotTell' "The setting was removed ($eventText) after the last failure, so whether the failure still matters cannot be told." }
            'Failure' {
                if ($result -eq 'Not applied') { return & $state 'stillPresent' "The latest attempt failed ($eventText) and the setting is not in the policy store at collection." }
                if ($dirty) { return & $state 'stillPresent' "The latest attempt failed ($eventText) and the policy store still marks the setting _Dirty (stored but not enforced) at collection." }
                # Held in the store: the policy flow's presence rule decides.
                $times = [System.Collections.Generic.List[datetime]]::new()
                foreach ($entry in @(Get-ITPropertyList $setting 'Events')) {
                    if ($null -eq $entry) { continue }
                    $entryKind = [string](Get-ITPropertyValue $entry 'Kind')
                    $time = Get-ITPropertyValue $entry 'TimeUtc'
                    if ($entryKind -in 'MergeFailure', 'SetFailure', 'CommandFailure', 'LicenceRejected' -and $time -is [datetime]) { $times.Add($time) }
                }
                # Failure events within a minute of each other are one attempt, as ConvertTo-ITAppliedSetting counts them.
                $repeat = Measure-ITRepeat -Times $times.ToArray() -EndUtc $EvidenceEndUtc
                if ($null -eq $repeat.Ongoing) {
                    $why = "The latest attempt failed ($eventText), but it is the only failed attempt in the Admin log and the policy store holds the setting: most settings are applied once and not logged again, so whether it still fails cannot be told."
                    if ($repeat.Attempts -ge 2) { $why = "The latest attempt failed ($eventText), but the end of the evidence is not known, so whether it still fails cannot be told." }
                    return & $state 'cannotTell' $why
                }
                $median = $repeat.EveryMinutes
                if ($repeat.Ongoing) { return & $state 'stillPresent' "The setting failed again about every $([int]$median) minutes, and the last failure ($eventText) is within that period of the end of the evidence." }
                return & $state 'cannotTell' "The setting failed about every $([int]$median) minutes, but not in the last period before the end of the evidence (the last failure is $eventText)."
            }
            default { return & $state 'cannotTell' "The setting's latest event has the kind '$(Format-ITFoundValue $kind)', which this module version does not know, so its state cannot be told." @(& $unknown 'LatestEvent.Kind' $kind) }
        }
    }
    if ($category -eq 'Services') {
        $match = [regex]::Match($id, '^Service\.(?<assessment>[^.]+)\.(?<name>.+)$')
        if (-not $match.Success) { return New-ITFactState -State 'cannotTell' -Why "The finding's ID '$(Format-ITFoundValue $id)' does not name a service assessment, so its state cannot be told." -Unrecognised @(& $unknown 'Id' $id) }
        $assessment = $match.Groups['assessment'].Value
        $name = $match.Groups['name'].Value
        $services = Get-ITPropertyValue $Facts 'Services'
        $source = [string](Get-ITPropertyValue $services 'Source')
        $origin = $(if ($source -like '*(WMI Win32_Service)') { 'the services WMI listed during the collection' } elseif ($source) { 'the services list of the msinfo32 report written during the collection' } else { 'the services list taken during the collection' })
        $row = $null
        foreach ($item in @(Get-ITPropertyList $services 'Services')) { if ($null -ne $item -and [string](Get-ITPropertyValue $item 'Name') -eq $name) { $row = $item; break } }
        # A WMI list carries its capture time in UTC (yyyy-MM-ddTHH:mm:ssZ); msinfo32 writes device time in the device's
        # own format, which is not converted here.
        $snapshot = $null
        $written = [string](Get-ITPropertyValue $services 'WrittenAt')
        $parsed = [datetime]::MinValue
        if ($written -and [datetime]::TryParseExact($written, "yyyy-MM-dd'T'HH:mm:ss'Z'", $culture, [Globalization.DateTimeStyles]'AssumeUniversal, AdjustToUniversal', [ref] $parsed)) { $snapshot = [datetime]::SpecifyKind($parsed, [DateTimeKind]::Utc) }
        $state = { param([string] $State, [string] $Why, [object[]] $Values = @()) New-ITFactState -State $State -Why $Why -FirstSeenUtc $snapshot -LastSeenUtc $snapshot -Occurrences 1 -Unrecognised $Values }
        $found = $(if ($null -ne $row) { " (state $(Format-ITFoundValue (Get-ITPropertyValue $row 'State')), start mode $(Format-ITFoundValue (Get-ITPropertyValue $row 'StartMode')))" } else { '' })
        switch ($assessment) {
            'Disabled' { return & $state 'stillPresent' "Disabled at collection$found, in $origin. The list is one snapshot, so a later change is not known." }
            'NotRunning' { return & $state 'stillPresent' "Not running at collection$found, in $origin. The list is one snapshot, so a later change is not known." }
            'NotListed' { return & $state 'stillPresent' "Not installed at collection: $origin is complete and has no row for it." }
            'Unrecognised' { return & $state 'cannotTell' "The state or start mode in $origin$found is not a value Win32_Service documents, so whether the service works cannot be told." }
            default { return & $state 'cannotTell' "The service assessment '$(Format-ITFoundValue $assessment)' is not one this module version knows, so its state cannot be told." @(& $unknown 'Assessment' $assessment) }
        }
    }
    if ($category -eq 'Autopilot') {
        # Both are snapshots taken during the collection: no times, one occurrence.
        $autopilot = Get-ITPropertyValue $Facts 'Autopilot'
        $state = { param([string] $State, [string] $Why, [object[]] $Values = @()) New-ITFactState -State $State -Why $Why -FirstSeenUtc $null -LastSeenUtc $null -Occurrences 1 -Unrecognised $Values }
        switch ($id) {
            'Autopilot.TenantMismatch' {
                $comparison = Get-ITPropertyValue $autopilot 'TenantComparison'
                if ([string](Get-ITPropertyValue $comparison 'State') -ne 'Differ') { return & $state 'cannotTell' "The Autopilot facts do not show the two tenants differing ($(Format-ITFoundValue (Get-ITPropertyValue $comparison 'State'))), so the finding's state cannot be told." }
                $downloaded = Get-ITPropertyValue (Get-ITPropertyValue $autopilot 'Profile') 'PolicyDownloadedUtc'
                $when = $(if ([string](Get-ITPropertyValue $downloaded 'Status') -eq 'Found') { " (downloaded$(& $at (Get-ITPropertyValue $downloaded 'Value')))" } else { '' })
                return & $state 'stillPresent' "At collection, the Autopilot profile the device holds$when names another tenant than the one dsregcmd /status shows the device joined to. The profile is the one the device last downloaded, so a change to the registration after that download is not known."
            }
            'Autopilot.TpmAttestationNotReady' {
                $tpm = Get-ITPropertyValue $autopilot 'Tpm'
                # Module data that cannot be read is never replaced by a guess: the error goes to Merge-ITFactFinding, which
                # names this finding and the message in Limits. The same holds for the other data files read below.
                $required = [string](Get-ITFactCatalog -Name Autopilot).tpm.requiredVersion
                $reasons = @(Get-ITTpmAttestationGap -Tpm $tpm -RequiredVersion $required)
                if ($reasons.Count -eq 0) { return & $state 'cannotTell' 'The TPM facts do not show the TPM unready for attestation, so the finding''s state cannot be told.' }
                $written = Get-ITPropertyValue $tpm 'WrittenAt'
                $when = $(if ([string](Get-ITPropertyValue $written 'Status') -eq 'Found') { " ($(Get-ITPropertyValue $written 'Value'), device time)" } else { '' })
                return & $state 'stillPresent' "At collection$when, TpmHliInfo_Output.txt says so: $($reasons -join ' ') It is one snapshot, so a later change (a firmware or TPM update) is not known."
            }
            'Autopilot.ProfileNotDownloaded' {
                $download = Get-ITPropertyValue $autopilot 'ProfileDownload'
                if ([string](Get-ITPropertyValue $download 'State') -ne 'Failed') { return & $state 'cannotTell' "The Autopilot facts do not show a failed profile request ($(Format-ITFoundValue (Get-ITPropertyValue $download 'State'))), so the finding's state cannot be told." }
                return & $state 'stillPresent' "At collection, no copy of the Autopilot profile names a tenant, and the profile request's error is recorded (ErrorCode $(Format-ITFoundValue (Get-ITPropertyValue $download 'ErrorCode')), ErrorReason '$(Format-ITFoundValue (Get-ITPropertyValue $download 'ErrorReason'))'). A later request that succeeded is not known: Windows asks for the profile during the out-of-box experience."
            }
            'Autopilot.JoinTypeMismatch' {
                $join = Get-ITPropertyValue $autopilot 'JoinComparison'
                if ([string](Get-ITPropertyValue $join 'State') -ne 'Differ') { return & $state 'cannotTell' "The Autopilot facts do not show the join types differing ($(Format-ITFoundValue (Get-ITPropertyValue $join 'State'))), so the finding's state cannot be told." }
                return & $state 'stillPresent' "At collection, $(Format-ITFoundValue (Get-ITPropertyValue $join 'Reason') 300) Both are one snapshot: the profile is the one the device last downloaded, and the join state is dsregcmd /status at collection."
            }
            default { return & $state 'cannotTell' "The Autopilot finding '$(Format-ITFoundValue $id)' is not one this module version knows, so its state cannot be told." @(& $unknown 'Id' $id) }
        }
    }
    if ($category -eq 'StateHistory') {
        $key = [string](Get-ITPropertyValue $Fact 'InstanceKey')
        $failed = @(foreach ($item in @(Get-ITPropertyList (Get-ITPropertyValue $Facts 'StateHistory') 'Items')) {
                if ($null -ne $item -and $key -and [int](Get-ITPropertyValue $item 'Failures') -gt 0 -and (Get-ITStateHistoryKey -Item $item) -eq $key) { $item }
            })
        if ($failed.Count -eq 0) { return New-ITFactState -State 'cannotTell' -Why "The state history has no failure of '$(Format-ITFoundValue $key)', so the finding's state cannot be told." -Unrecognised @(& $unknown 'InstanceKey' $key) }
        $first = $null
        $last = $null
        $count = 0
        $open = $null
        $end = $null
        foreach ($item in $failed) {
            $count = [Math]::Max($count, [int](Get-ITPropertyValue $item 'Failures'))
            $states = @(Get-ITPropertyList $item 'States')
            foreach ($entry in $states) {
                $time = Get-ITPropertyValue $entry 'Utc'
                if ([string](Get-ITPropertyValue $entry 'Outcome') -ne 'Failed' -or $time -isnot [datetime]) { continue }
                if ($null -eq $first -or $time -lt $first) { $first = $time }
                if ($null -eq $last -or $time -gt $last) { $last = $time }
            }
            if ((Get-ITPropertyValue $item 'Recovered') -ne $true) { $open = $item }
            else { $end = $states[$states.Count - 1] }
        }
        if ($null -ne $open) { return New-ITFactState -State 'cannotTell' -Why "The last state the Autopilot collector saw is '$(Format-ITFoundValue (Get-ITPropertyValue $open 'Outcome'))', which is not a finished one, so whether it still fails cannot be told." -FirstSeenUtc $first -LastSeenUtc $last -Occurrences $count }
        return New-ITFactState -State 'recovered' -Why "The last state the Autopilot collector saw is '$(Format-ITStateHistoryText $end)', first seen$(& $at $end.Utc)." -FirstSeenUtc $first -LastSeenUtc $last -Occurrences $count
    }
    if ($category -eq 'Entra') {
        $key = [string](Get-ITPropertyValue $Fact 'InstanceKey')
        $entra = Get-ITPropertyValue $Facts 'Entra'
        $items = @(foreach ($item in @(Get-ITPropertyList $entra 'Items')) { if ($null -ne $item -and $key -and (Get-ITPropertyValue $item 'Finding') -and (Get-ITEntraFindingKey -Item $item) -eq $key) { $item } })
        if ($items.Count -eq 0) { return New-ITFactState -State 'cannotTell' -Why "The Microsoft Entra ID facts have no error '$(Format-ITFoundValue $key)', so the finding's state cannot be told." -Unrecognised @(& $unknown 'InstanceKey' $key) }
        $first = $null
        $last = $null
        $count = 0
        foreach ($item in $items) {
            $count += [int]$item.Count
            if ($item.FirstUtc -is [datetime] -and ($null -eq $first -or $item.FirstUtc -lt $first)) { $first = $item.FirstUtc }
            if ($item.LastUtc -is [datetime] -and ($null -eq $last -or $item.LastUtc -gt $last)) { $last = $item.LastUtc }
        }
        $state = { param([string] $State, [string] $Why) New-ITFactState -State $State -Why $Why -FirstSeenUtc $first -LastSeenUtc $last -Occurrences $count }
        if ($items[0].Finding -eq 'join') {
            $joined = Get-ITPropertyValue $entra 'Joined'
            $success = Get-ITPropertyValue $joined 'LastJoinUtc'
            switch (Get-ITEntraJoinState -Joined $joined -LastUtc $last) {
                'Joined' { return & $state 'recovered' $(if ((Get-ITPropertyValue $joined 'Entra') -eq $true) { 'dsregcmd /status shows the device joined to Microsoft Entra ID at collection.' } else { "A later event says the device joined$(& $at $success)." }) }
                'NotJoined' { return & $state 'stillPresent' 'dsregcmd /status shows that the device is not joined to Microsoft Entra ID at collection.' }
                default { return & $state 'cannotTell' 'The package does not say whether the device is joined to Microsoft Entra ID, and no later event says that a join succeeded.' }
            }
        }
        $silent = 'A sign-in that succeeds is not logged there, so whether it works again cannot be told.'
        foreach ($item in $items) { if ($item.Ongoing -eq $true) { return & $state 'stillPresent' "It was logged again about every $([Math]::Max(1, [int]$item.EveryMinutes)) minutes, and the last one$(& $at $last) is within that time of the end of the evidence." } }
        if (@($items | Where-Object { -not $_.Settled }).Count -eq 0) {
            $note = [string](Get-ITPropertyValue (Get-ITPropertyValue (Get-ITFactCatalog -Name Entra).findings $items[0].Finding) 'settled')
            return & $state 'cannotTell' "It was logged for a short time only, the last one$(& $at $last), and not again before the end of the evidence. $silent$(if ($note) { " $note" })"
        }
        return & $state 'cannotTell' "The last one is$(& $at $last). $silent"
    }
    if ($category -eq 'BitLocker') {
        $key = [string](Get-ITPropertyValue $Fact 'InstanceKey')
        $bitlocker = Get-ITPropertyValue $Facts 'BitLocker'
        if ($key -eq 'policy|notApplied' -and (Get-ITPropertyValue (Get-ITPropertyValue $bitlocker 'Applied') 'NotApplied')) {
            $read = Get-ITPropertyValue (Get-ITPropertyValue $bitlocker 'State') 'ReadUtc'
            return New-ITFactState -State 'stillPresent' -Why "The policy was there and the drive was not encrypted when the device was read$(& $at $read). It is one snapshot: a sync or a run of the task since then does not show here." -FirstSeenUtc $read -LastSeenUtc $read -Occurrences 1
        }
        $failure = $null
        foreach ($drive in @(Get-ITPropertyList $bitlocker 'Drives')) { foreach ($entry in @(Get-ITPropertyList $drive 'Failures')) { if ($null -ne $entry -and $key -and [string](Get-ITPropertyValue $entry 'Key') -eq $key) { $failure = $entry } } }
        if ($null -eq $failure) { return New-ITFactState -State 'cannotTell' -Why "The BitLocker facts have no failure '$(Format-ITFoundValue $key)', so the finding's state cannot be told." -Unrecognised @(& $unknown 'InstanceKey' $key) }
        $last = Get-ITPropertyValue $failure 'LastUtc'
        $state = { param([string] $State, [string] $Why) New-ITFactState -State $State -Why $Why -FirstSeenUtc (Get-ITPropertyValue $failure 'FirstUtc') -LastSeenUtc $last -Occurrences (Get-ITPropertyValue $failure 'Count') }
        if ($key -like '*|key') {
            if ([string](Get-ITPropertyValue $bitlocker 'Evidence') -ne 'Read') { return & $state 'cannotTell' "The last recorded attempt$(& $at $last) failed, but the log was read only in part, so a later success may be missing." }
            return & $state 'stillPresent' "The last recorded attempt$(& $at $last) failed. Windows logs a success too (event 845), and none follows up to the end of the log."
        }
        $protected = Get-ITPropertyValue $failure 'Protected'
        $read = Get-ITPropertyValue $failure 'ReadUtc'
        if ($protected -eq $true) { return & $state 'recovered' "$(if ($key -like '[?]|*') { 'Every drive of the device' } else { 'The drive' }) was encrypted and protected when it was read$(& $at $read), after the last failure$(& $at $last)." }
        if ($protected -eq $false) { return & $state 'stillPresent' "The drive was not encrypted when it was read$(& $at $read), after the last failure$(& $at $last)." }
        if ((Get-ITPropertyValue $failure 'Further') -eq $true) { return & $state 'cannotTell' "A recovery key was saved later$(& $at (Get-ITPropertyValue $failure 'SavedUtc')), so the setup of BitLocker went further after this. No event says whether the drive was then encrypted." }
        if ((Get-ITPropertyValue $failure 'Ongoing') -eq $true) { return & $state 'stillPresent' "It failed again about every $([Math]::Max(1, [int](Get-ITPropertyValue $failure 'EveryMinutes'))) minutes, and the last one$(& $at $last) is within that time of the end of the evidence." }
        return & $state 'cannotTell' "$(if ($last -is [datetime]) { "The last one is$(& $at $last)." } else { 'It is logged without a time.' }) No event says whether the drive was encrypted after that."
    }
    if ($category -eq 'PlatformSso' -or ($category -eq 'Identity' -and $null -ne (Get-ITPropertyValue (Get-ITPropertyValue $Facts 'Identity') 'PlatformSso'))) {
        # A Mac: the enrollment, the installed profiles and the Platform SSO status are each one snapshot at collection.
        $seen = Get-ITPropertyValue (Get-ITPropertyValue $Facts 'Identity') 'CapturedUtc'
        if ($seen -isnot [datetime]) { $seen = $null }
        return New-ITFactState -State 'stillPresent' -Why "This is how the Mac was when the package was collected$(& $at $seen). It is one snapshot, so a change made on the Mac or in the tenant since then may not show here." -FirstSeenUtc $seen -LastSeenUtc $seen -Occurrences 1
    }
    if ($category -eq 'DeviceActions') {
        $wipe = Get-ITPropertyValue (Get-ITPropertyValue (Get-ITPropertyValue $Facts 'Identity') 'Events') 'Wipe'
        if ([string](Get-ITPropertyValue $Fact 'InstanceKey') -eq 'action|wipe' -and $null -ne $wipe) {
            return New-ITFactState -State 'stillPresent' -Why "The package was collected after Windows could not run the wipe$(& $at $wipe.LastUtc), so the device was not wiped." -FirstSeenUtc $wipe.FirstUtc -LastSeenUtc $wipe.LastUtc -Occurrences $wipe.Failures
        }
    }
    if ($category -eq 'Identity') {
        $identity = Get-ITPropertyValue $Facts 'Identity'
        $enrollment = [string](Get-ITPropertyValue (Get-ITPropertyValue $identity 'Enrollment') 'State')
        $state = { param([string] $State, [string] $Why, [object[]] $Values = @()) New-ITFactState -State $State -Why $Why -FirstSeenUtc $null -LastSeenUtc $null -Occurrences 1 -Unrecognised $Values }
        $key = [string](Get-ITPropertyValue $Fact 'InstanceKey')
        $events = Get-ITPropertyValue $identity 'Events'
        $auto = Get-ITPropertyValue $events 'AutoEnrollment'
        if ($key -eq 'enrollment|auto' -and $null -ne $auto) {
            $soon = Test-ITIdentityJustJoined -Identity $identity -Catalog (Get-ITFactCatalog -Name Identity)
            $why = $(if ($soon) { "The device joined$(& $at (Get-ITPropertyValue (Get-ITPropertyValue $identity 'Join') 'LastJoinUtc')), shortly before the collection, and Windows tries again, so enrollment may not have finished." } else { "At collection, the device had no enrollment in Intune, and the log has no automatic enrollment that worked after the last failure$(& $at $auto.LastFailureUtc)." })
            return New-ITFactState -State $(if ($soon) { 'cannotTell' } else { 'stillPresent' }) -Why $why -FirstSeenUtc $auto.FirstFailureUtc -LastSeenUtc $auto.LastFailureUtc -Occurrences $auto.Failures
        }
        if ($null -eq $identity -or $key -notin 'enrollment|none', 'enrollment|address') { return & $state 'cannotTell' "The identity facts have nothing for '$(Format-ITFoundValue $key)', so the finding's state cannot be told." @(& $unknown 'InstanceKey' $key) }
        $soon = Test-ITIdentityJustJoined -Identity $identity -Catalog (Get-ITFactCatalog -Name Identity)
        if ($enrollment -eq 'None' -and $soon) { return & $state 'cannotTell' "The device joined$(& $at (Get-ITPropertyValue (Get-ITPropertyValue $identity 'Join') 'LastJoinUtc')), shortly before the collection, so enrollment may not have finished." }
        $what = $(if ($key -eq 'enrollment|none') { 'the device was joined, had no enrollment in Intune, and dsregcmd /status showed no MDM address' } else { "dsregcmd /status showed an address that is not Intune's$(if ($enrollment -eq 'None') { ', and the device had no enrollment in Intune' })" })
        return & $state 'stillPresent' "At collection, $what. It is one snapshot, so a change made in the tenant since then may not show here."
    }
    if ($category -eq 'LocalAdministrators') {
        $administrators = Get-ITPropertyValue $Facts 'LocalAdministrators'
        $key = [string](Get-ITPropertyValue $Fact 'InstanceKey')
        $member = @(foreach ($entry in (Get-ITPropertyList $administrators 'Members')) { if ($key -and [string](Get-ITPropertyValue $entry 'Sid') -eq $key) { $entry } })
        if ($member.Count -eq 0) { return New-ITFactState -State 'cannotTell' -Why "The facts have no local administrator '$(Format-ITFoundValue $key)', so the finding's state cannot be told." -Unrecognised @(& $unknown 'InstanceKey' $key) }
        $first = $(if ($member[0].AddedUtc -is [datetime]) { $member[0].AddedUtc } else { $member[0].CreatedUtc })
        $read = Get-ITPropertyValue $administrators 'CapturedUtc'
        if ([string](Get-ITPropertyValue $administrators 'Setup') -eq 'InProgress') { return New-ITFactState -State 'cannotTell' -Why "The account was an administrator when the list was read$(& $at $read), but Windows setup was not finished, so a policy or Windows LAPS may still explain it." -FirstSeenUtc $first -LastSeenUtc $read -Occurrences 1 }
        return New-ITFactState -State 'stillPresent' -Why "The account was an administrator when the list was read$(& $at $read)." -FirstSeenUtc $first -LastSeenUtc $read -Occurrences 1
    }
    if ($category -eq 'Network') {
        # One endpoint test, the latest in the package: a snapshot. Long before the end of the evidence it says little
        # about now (Network.json, findings.staleHours).
        $network = Get-ITPropertyValue $Facts 'Network'
        $tested = $null
        foreach ($run in @(Get-ITPropertyList $network 'Runs')) { $time = Get-ITPropertyValue $run 'CapturedUtc'; if ($time -is [datetime] -and ($null -eq $tested -or $time -gt $tested)) { $tested = $time } }
        if ($null -eq $tested) { return New-ITFactState -State 'cannotTell' -Why 'The facts hold no endpoint test with a time, so the finding''s state cannot be told.' }
        $stale = 24
        $value = [int](Get-ITPropertyValue (Get-ITPropertyValue (Get-ITFactCatalog -Name Network) 'findings') 'staleHours')
        if ($value -gt 0) { $stale = $value }
        if ($EvidenceEndUtc -is [datetime] -and ($EvidenceEndUtc - $tested).TotalHours -gt $stale) {
            return New-ITFactState -State 'cannotTell' -Why "The latest endpoint test ran$(& $at $tested), more than $stale hours before the end of the evidence, so it does not say how the network is now." -FirstSeenUtc $tested -LastSeenUtc $tested -Occurrences 1
        }
        return New-ITFactState -State 'stillPresent' -Why "The latest endpoint test in the package ran$(& $at $tested) and $(if ([string](Get-ITPropertyValue $Fact 'Id') -clike 'Network.Inspected.*') { 'got certificates from these issuers. It is one test: nothing after it shows other ones.' } else { 'did not reach these addresses. It is one test: nothing after it shows that they were reached.' })" -FirstSeenUtc $tested -LastSeenUtc $tested -Occurrences 1
    }
    if ($category -eq 'Agent') {
        # Whether the Intune agent of a Mac runs (Facts.Agent): one snapshot, unless its log says it was at work just before.
        $presence = Get-ITMacAgentRunState -Agent (Get-ITPropertyValue $Facts 'Agent')
        return New-ITFactState -State $presence.State -Why $presence.Why -FirstSeenUtc $presence.SeenUtc -LastSeenUtc $presence.SeenUtc -Occurrences 1
    }
    if ($category -eq 'FileVault' -or $category -eq 'Protection') {
        # FileVault and the protection of macOS, as the Mac answered at collection: one snapshot.
        $read = Get-ITPropertyValue (Get-ITPropertyValue $Facts 'Security') 'CapturedUtc'
        $seen = $(if ($read -is [datetime]) { $read })
        return New-ITFactState -State 'stillPresent' -Why "This is how the Mac answered when the package was collected$(& $at $seen). It is one snapshot, so a change since then does not show here." -FirstSeenUtc $seen -LastSeenUtc $seen -Occurrences 1
    }
    if ($category -eq 'RefusedProfiles') {
        # A profile the Mac refuses, from macOS's log of MDM commands (Facts.Setup).
        $key = [string](Get-ITPropertyValue $Fact 'InstanceKey')
        $entry = $null
        foreach ($item in @(Get-ITPropertyList (Get-ITPropertyValue $Facts 'Setup') 'Refused')) { if ($null -ne $item -and "profileRefused|$(Get-ITPropertyValue $item 'Key')" -ceq $key) { $entry = $item } }
        if ($null -eq $entry) { return New-ITFactState -State 'cannotTell' -Why "The facts have no refused profile '$(Format-ITFoundValue $key)', so the finding's state cannot be told." -Unrecognised @(& $unknown 'InstanceKey' $key) }
        $presence = Get-ITMacSetupPresence -LastUtc $entry.LastUtc -EvidenceEndUtc $EvidenceEndUtc
        return New-ITFactState -State $presence.State -Why $presence.Why -FirstSeenUtc $entry.FirstUtc -LastSeenUtc $entry.LastUtc -Occurrences $entry.Count
    }
    if ($category -eq 'SsoErrors') {
        # Errors of single sign-on in a Mac's logs (Private/Mac/Get-ITMacSsoError.ps1). One finding can come from several logs.
        $key = [string](Get-ITPropertyValue $Fact 'InstanceKey')
        $items = @(Get-ITPropertyList (Get-ITPropertyValue (Get-ITPropertyValue $Facts 'Identity') 'SsoErrors') 'Items' | Where-Object { $key -and [string](Get-ITPropertyValue $_ 'Finding') -ceq $key })
        if ($items.Count -eq 0) { return New-ITFactState -State 'cannotTell' -Why "The facts have no single sign-on error '$(Format-ITFoundValue $key)', so the finding's state cannot be told." -Unrecognised @(& $unknown 'InstanceKey' $key) }
        $first = $null; $last = $null; $count = 0; $going = $null
        foreach ($item in $items) {
            if ($item.FirstUtc -is [datetime] -and ($null -eq $first -or $item.FirstUtc -lt $first)) { $first = $item.FirstUtc }
            if ($item.LastUtc -is [datetime] -and ($null -eq $last -or $item.LastUtc -gt $last)) { $last = $item.LastUtc }
            $count = [Math]::Min([long][int]::MaxValue, $count + $item.Count)
            if ($item.Ongoing -eq $true -and $null -eq $going) { $going = $item }
        }
        if ($null -ne $going) { return New-ITFactState -State 'stillPresent' -Why "It was logged again about every $([Math]::Max(1, [Math]::Round([double]$going.EveryMinutes))) minutes, and the last one$(& $at $going.LastUtc) is within that time of the end of the evidence." -FirstSeenUtc $first -LastSeenUtc $last -Occurrences $count }
        return New-ITFactState -State 'cannotTell' -Why "$(if ($null -ne $last) { "The last one is$(& $at $last)." } else { 'It is logged without a time.' }) These logs do not say whether signing in works again." -FirstSeenUtc $first -LastSeenUtc $last -Occurrences $count
    }
    # Updates of macOS (Private/Mac/Get-ITMacUpdateFact.ps1).
    if ($category -eq 'MacUpdates') { return Get-ITMacUpdateFindingState -Fact $Fact -Facts $Facts }
    if ($category -eq 'Profiles') {
        # The profiles installed on a Mac, as the collector listed them: one snapshot at collection.
        $collected = Get-ITPropertyValue (Get-ITPropertyValue $Facts 'Settings') 'CollectedUtc'
        $seen = $(if ($collected -is [datetime]) { $collected })
        return New-ITFactState -State 'stillPresent' -Why "The profiles were all installed when the package was collected$(& $at $seen). It is one snapshot, so a change made in the tenant since then may not show here." -FirstSeenUtc $seen -LastSeenUtc $seen -Occurrences 1
    }
    if ($category -eq 'Certificates') {
        $certificates = Get-ITPropertyValue (Get-ITPropertyValue $Facts 'LocalIdentity') 'Certificates'
        $key = [string](Get-ITPropertyValue $Fact 'InstanceKey')
        $entry = @(foreach ($item in (Get-ITPropertyList $certificates 'Management')) { if ($key -and "certificate|$(Get-ITPropertyValue $item 'Provider')" -eq $key) { $item } })
        if ($entry.Count -eq 0) { return New-ITFactState -State 'cannotTell' -Why "The facts have no certificate '$(Format-ITFoundValue $key)', so the finding's state cannot be told." -Unrecognised @(& $unknown 'InstanceKey' $key) }
        $read = Get-ITPropertyValue $certificates 'CapturedUtc'
        $end = Get-ITPropertyValue $entry[0] 'NotAfterUtc'
        return New-ITFactState -State 'stillPresent' -Why "The certificate had expired when the list of certificates was read$(& $at $read). It is one snapshot: an enrollment made since then gives the device a new certificate." -FirstSeenUtc $end -LastSeenUtc $read -Occurrences 1
    }
    if ($category -eq 'UpdateSource') {
        $read = Get-ITPropertyValue (Get-ITPropertyValue $Facts 'Updates') 'ReadUtc'
        return New-ITFactState -State 'stillPresent' -Why "It was so when the update policies were read on the device$(& $at $read). It is one snapshot: a policy changed since then does not show here." -FirstSeenUtc $read -LastSeenUtc $read -Occurrences 1
    }
    New-ITFactState -State 'cannotTell' -Why "The fact finding's category '$(Format-ITFoundValue $category)' is not one this module version gives a state (Configuration, Services, Autopilot, StateHistory, Entra, BitLocker, Identity, LocalAdministrators, Certificates, UpdateSource, Network)." -Unrecognised @(& $unknown 'Category' $category)
}

function ConvertTo-ITFactEvidence {
    <#
    .SYNOPSIS
        A fact finding's evidence (IntuneTroubleshooter.Evidence) in the shape of the analysis findings' evidence.
    #>
    [CmdletBinding()]
    param([AllowNull()][object[]] $Evidence, [string] $Category)
    foreach ($item in @($Evidence)) {
        if ($null -eq $item) { continue }
        $time = Get-ITPropertyValue $item 'Timestamp'
        $basis = Get-ITPropertyValue $item 'TimeBasis'
        [pscustomobject]@{
            PSTypeName    = 'IntuneTroubleshooter.AnalysisEvidence'
            Source        = $null
            SourceFile    = Get-ITPropertyValue $item 'SourceFile'
            Record        = Get-ITPropertyValue $item 'Record'
            EventId       = Get-ITPropertyValue $item 'EventId'
            TimeUtc       = $(if ($basis -ne 'Unknown') { $time } else { $null })
            LocalTime     = $(if ($basis -eq 'Unknown') { $time } else { $null })
            # Without a time it is a snapshot: the policy store or the services list at collection.
            TimeBasis     = $(if ($null -ne $basis) { $basis } elseif ($null -eq $time) { 'Snapshot' } else { $null })
            Pattern       = $null
            PatternStatus = $null
            Link          = $null
            Confidence    = $null
            Excerpt       = Get-ITPropertyValue $item 'Excerpt'
            Note          = "From the device facts ($Category)."
        }
    }
}

function ConvertTo-ITFactReference {
    <#
    .SYNOPSIS
        A fact finding's references ({ title, url }) in the shape of the analysis findings' references.
    #>
    [CmdletBinding()]
    param([AllowNull()][object[]] $Reference)
    foreach ($item in @($Reference)) {
        if ($null -eq $item) { continue }
        $title = Get-ITPropertyValue $item 'title'
        $url = Get-ITPropertyValue $item 'url'
        if ($item -is [string]) { $url = $item }
        if (-not $title -and -not $url) { continue }
        [pscustomobject]@{ Key = $(if ($url) { [string]$url } else { [string]$title }); Title = [string]$title; Url = [string]$url; Checked = $null; ThirdParty = $null }
    }
}

function ConvertTo-ITFactCause {
    <#
    .SYNOPSIS
        A fact finding's causes as likely causes: a setting's documented causes one by one, else the finding's Cause.
        Each keeps the finding's confidence, as the report showed it before, and says in Basis how it is known. A finding
        whose cause is less certain than what it says has CauseConfidence.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Fact)
    $confidence = [string](Get-ITPropertyValue $Fact 'CauseConfidence')
    if (-not $confidence) { $confidence = [string](Get-ITPropertyValue $Fact 'Confidence') }
    $basisOf = {
        param($Mark)
        switch ([string]$Mark) {
            '' { $null }
            'Documented' { 'Documented by Microsoft (module data)' }
            'Observed' { 'Observed in packages (module data)' }
            default { "Marked '$(Format-ITFoundValue $Mark)' in the module data (not a mark this module version knows)" }
        }
    }
    $causes = @(Get-ITPropertyList (Get-ITPropertyValue $Fact 'Setting') 'Causes')
    $made = @(foreach ($cause in $causes) {
            if ($null -eq $cause -or -not (Get-ITPropertyValue $cause 'Text')) { continue }
            $reference = @(ConvertTo-ITFactReference @(Get-ITPropertyList $cause 'Reference'))
            [pscustomobject]@{ Text = [string](Get-ITPropertyValue $cause 'Text'); Confidence = $confidence; Basis = (& $basisOf (Get-ITPropertyValue $cause 'Mark')); Reference = $(if ($reference.Count) { $reference[0].Key } else { $null }); FurtherChecks = @() }
        })
    if ($made.Count -eq 0 -and (Get-ITPropertyValue $Fact 'Cause')) {
        $made = @([pscustomobject]@{ Text = [string](Get-ITPropertyValue $Fact 'Cause'); Confidence = $confidence; Basis = (& $basisOf (Get-ITPropertyValue $Fact 'Mark')); Reference = $null; FurtherChecks = @() })
    }
    $made
}

function New-ITFactSettingReference {
    <#
    .SYNOPSIS
        The setting a finding concerns, as the report finds it in the settings view: scope, user, area, setting, CSP
        URI, and its result.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Creates an in-memory object only.')]
    [CmdletBinding()]
    param([AllowNull()] $Setting)
    if ($null -eq $Setting) { return $null }
    [pscustomobject]@{
        Scope      = Get-ITPropertyValue $Setting 'Scope'
        UserSid    = Get-ITPropertyValue $Setting 'UserSid'
        Area       = Get-ITPropertyValue $Setting 'Area'
        Setting    = Get-ITPropertyValue $Setting 'Setting'
        CspUri     = Get-ITPropertyValue $Setting 'CspUri'
        Result     = Get-ITPropertyValue $Setting 'Result'
        ResultText = Get-ITPropertyValue $Setting 'ResultText'
    }
}

function ConvertTo-ITFactAnalysisFinding {
    <#
    .SYNOPSIS
        A fact finding as an analysis finding (IntuneTroubleshooter.Finding, the same fields in the same order), with
        its state.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Fact, [Parameter(Mandatory)] $State, [Parameter(Mandatory)][string] $Id, [AllowNull()] $Facts)
    $category = [string](Get-ITPropertyValue $Fact 'Category')
    $setting = Get-ITPropertyValue $Fact 'Setting'
    $instanceKey = $null
    $subject = $null
    if ($null -ne $setting) {
        $scope = [string](Get-ITPropertyValue $setting 'Scope')
        $sid = [string](Get-ITPropertyValue $setting 'UserSid')
        $uri = [string](Get-ITPropertyValue $setting 'CspUri')
        $name = "$(Get-ITPropertyValue $setting 'Area')/$(Get-ITPropertyValue $setting 'Setting')"
        $instanceKey = $(if ($uri) { $uri } else { "$name|$scope" })
        if ($sid) { $instanceKey += "|$sid" }
        $subject = "$name ($(if ($scope) { $scope } else { 'scope not recorded' }))"
    }
    elseif ($category -eq 'Services') {
        $match = [regex]::Match([string](Get-ITPropertyValue $Fact 'Id'), '^Service\.[^.]+\.(?<name>.+)$')
        if ($match.Success) {
            $instanceKey = $match.Groups['name'].Value
            $subject = $instanceKey
            foreach ($item in @(Get-ITPropertyList (Get-ITPropertyValue $Facts 'Services') 'Services')) {
                if ($null -ne $item -and [string](Get-ITPropertyValue $item 'Name') -eq $instanceKey -and (Get-ITPropertyValue $item 'DisplayName')) { $subject = "$(Get-ITPropertyValue $item 'DisplayName') ($instanceKey)"; break }
            }
        }
    }
    else {
        # Other fact findings (Autopilot, StateHistory, Entra) name their own subject and instance key.
        $instanceKey = [string](Get-ITPropertyValue $Fact 'InstanceKey')
        $subject = [string](Get-ITPropertyValue $Fact 'Subject')
        if (-not $instanceKey) { $instanceKey = $null }
        if (-not $subject) { $subject = $null }
    }
    [pscustomobject]@{
        PSTypeName      = 'IntuneTroubleshooter.Finding'
        Id              = $Id
        Rule            = $null
        RuleVersion     = $null
        Severity        = [string](Get-ITPropertyValue $Fact 'Severity')
        Confidence      = [string](Get-ITPropertyValue $Fact 'Confidence')
        State           = $State.State
        StateWhy        = $State.Why
        StateLabel      = $null
        Title           = [string](Get-ITPropertyValue $Fact 'Title')
        WhatHappened    = [string](Get-ITPropertyValue $Fact 'Summary')
        WhyItMatters    = $null
        LikelyCauses    = @(ConvertTo-ITFactCause -Fact $Fact)
        Recommendations = [string[]]@(Get-ITPropertyList $Fact 'Recommendations')
        References      = @(ConvertTo-ITFactReference @(Get-ITPropertyList $Fact 'References'))
        Flow            = $null
        Step            = $null
        StepLabel       = $null
        Zone            = $null
        Placed          = 'cannot be placed'
        InstanceKey     = $instanceKey
        Subject         = $subject
        Occurrences     = $State.Occurrences
        FirstSeenUtc    = $State.FirstSeenUtc
        LastSeenUtc     = $State.LastSeenUtc
        Evidence        = @(ConvertTo-ITFactEvidence -Evidence @(Get-ITPropertyList $Fact 'Evidence') -Category $category)
        Origin          = 'Facts'
        Category        = $category
        Setting         = (New-ITFactSettingReference -Setting $setting)
        FactFindings    = [string[]]@([string](Get-ITPropertyValue $Fact 'Id'))
        Problem         = Get-ITPropertyValue $Fact 'Problem'
        ErrorCode       = Get-ITPropertyValue $Fact 'ErrorCode'
    }
}

function Add-ITFactToFinding {
    <#
    .SYNOPSIS
        Folds a setting's fact finding into the policy flow finding for the same setting: the evidence, likely causes and
        references it does not have yet, what its error code means when only the fact finding knows, the category and the
        setting, and the fact finding's ID in FactFindings.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Changes an in-memory object only.')]
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Target, [Parameter(Mandatory)] $Fact)
    $category = [string](Get-ITPropertyValue $Fact 'Category')
    $evidence = [System.Collections.Generic.List[object]]::new()
    $seen = New-Object System.Collections.Hashtable ([System.StringComparer]::Ordinal)
    $keyOf = { param($Item) $record = ConvertTo-ITEvidenceRecord (Get-ITPropertyValue $Item 'Record'); if ($null -ne $record) { "r|$record" } else { "x|$(Get-ITPropertyValue $Item 'SourceFile')|$(Get-ITPropertyValue $Item 'Excerpt')" } }
    foreach ($item in @($Target.Evidence)) { if ($null -ne $item) { $evidence.Add($item); $seen[(& $keyOf $item)] = $true } }
    foreach ($item in @(ConvertTo-ITFactEvidence -Evidence @(Get-ITPropertyList $Fact 'Evidence') -Category $category)) {
        $key = & $keyOf $item
        if ($seen.ContainsKey($key)) { continue }
        $seen[$key] = $true
        $evidence.Add($item)
    }
    $Target.Evidence = $evidence.ToArray()
    $causes = [System.Collections.Generic.List[object]]::new()
    foreach ($item in @($Target.LikelyCauses)) { if ($null -ne $item) { $causes.Add($item) } }
    foreach ($item in @(ConvertTo-ITFactCause -Fact $Fact)) {
        $known = $false
        foreach ($cause in $causes) { if ([string](Get-ITPropertyValue $cause 'Text') -eq $item.Text) { $known = $true } }
        if (-not $known) { $causes.Add($item) }
    }
    $Target.LikelyCauses = $causes.ToArray()
    $references = [System.Collections.Generic.List[object]]::new()
    foreach ($item in @($Target.References)) { if ($null -ne $item) { $references.Add($item) } }
    foreach ($item in @(ConvertTo-ITFactReference @(Get-ITPropertyList $Fact 'References'))) {
        $known = $false
        foreach ($reference in $references) { if ($item.Url -and [string](Get-ITPropertyValue $reference 'Url') -eq $item.Url) { $known = $true } }
        if (-not $known) { $references.Add($item) }
    }
    $Target.References = $references.ToArray()
    # The settings catalogue explains codes the analysis rules do not hold. Only the same code is taken over.
    $code = Get-ITPropertyValue $Fact 'ErrorCode'
    if ($null -ne $code -and $code.Name -and ($null -eq $Target.ErrorCode -or (-not $Target.ErrorCode.Name -and $code.Hex -and $Target.ErrorCode.Hex -eq $code.Hex))) { $Target.ErrorCode = $code }
    $Target.Category = $category
    $Target.Setting = New-ITFactSettingReference -Setting (Get-ITPropertyValue $Fact 'Setting')
    $Target.FactFindings = [string[]]@(@($Target.FactFindings) + [string](Get-ITPropertyValue $Fact 'Id'))
}
