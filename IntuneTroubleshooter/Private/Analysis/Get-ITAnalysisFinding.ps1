function Expand-ITFindingText {
    <#
    .SYNOPSIS
        Fills a finding rule's text: {name} is replaced by the value of that name; names without a value become ''.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', 'Values', Justification = 'Used inside the replacement script block, which the rule does not see.')]
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()][string] $Template, [hashtable] $Values = @{})
    if (-not $Template) { return $Template }
    [regex]::Replace($Template, '\{(\w+)\}', { param($found) $value = $Values[$found.Groups[1].Value]; if ($null -eq $value) { '' } else { [string]$value } })
}

function Get-ITCodeFindingRule {
    <#
    .SYNOPSIS
        The ID of the finding rule for a code: the one that stands in for a general rule when the step has that code
        (insteadOf and codes in AnalysisRules.json findingRules), else the general rule itself.
    .DESCRIPTION
        A check-in the service answered with 'too many requests' needs other advice than one that never reached it.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][string] $RuleId, [AllowNull()][string] $Code, [Parameter(Mandatory)] $Knowledge)
    $info = Get-ITCodeInfo -Code $Code -Knowledge $Knowledge
    if ($null -ne $info) {
        foreach ($text in $info.Code.ToLowerInvariant(), $info.Hex) {
            if ($text -and $Knowledge.RuleByCode.ContainsKey("$RuleId|$text")) { return $Knowledge.RuleByCode["$RuleId|$text"] }
        }
    }
    $RuleId
}

function New-ITFinding {
    <#
    .SYNOPSIS
        A finding from a finding rule (AnalysisRules.json findingRules), its values and evidence.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Creates an in-memory object only.')]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string] $RuleId,
        [Parameter(Mandatory)] $Context,
        [hashtable] $Values = @{},
        $Instance,
        $Step,
        [string] $Confidence,
        $Presence,
        [object[]] $Evidence = @(),
        [object[]] $LikelyCauses = @(),
        [int] $Occurrences = 1,
        $FirstSeenUtc,
        $LastSeenUtc,
        # The error code; the step's own when it is not given, none when it is given empty.
        [AllowNull()][AllowEmptyString()][string] $Code,
        [string] $Placed = 'failed step found'
    )
    $rule = $Context.Knowledge.FindingRules[$RuleId]
    if ($null -eq $rule) {
        $Context.Limits.Add("The finding rule $RuleId is not defined or not usable in AnalysisRules.json; a finding it would have made is not shown.")
        return $null
    }
    $references = @(foreach ($name in @(Get-ITPropertyList $rule 'references')) {
            $reference = Get-ITPropertyValue $Context.Knowledge.References ([string]$name)
            if ($null -eq $reference) { $Context.Limits.Add("Finding rule $RuleId names the reference '$name', which is not defined."); continue }
            [pscustomobject]@{ Key = [string]$name; Title = [string](Get-ITPropertyValue $reference 'title'); Url = [string](Get-ITPropertyValue $reference 'url'); Checked = [string](Get-ITPropertyValue $reference 'checked'); ThirdParty = [bool](Get-ITPropertyValue $reference 'thirdParty') }
        })
    foreach ($cause in $LikelyCauses) {
        if ($cause.Reference -and -not ($references | Where-Object { $_.Key -eq $cause.Reference })) {
            $reference = Get-ITPropertyValue $Context.Knowledge.References $cause.Reference
            if ($null -ne $reference) { $references += [pscustomobject]@{ Key = $cause.Reference; Title = [string](Get-ITPropertyValue $reference 'title'); Url = [string](Get-ITPropertyValue $reference 'url'); Checked = [string](Get-ITPropertyValue $reference 'checked'); ThirdParty = [bool](Get-ITPropertyValue $reference 'thirdParty') } }
        }
    }
    $flowId = [string](Get-ITPropertyValue $rule 'flow')
    if (-not $Confidence) { $Confidence = 'High confidence' }
    $evidenceCap = [int](Get-ITPropertyValue $Context.Knowledge.Limits 'evidencePerStep')
    if ($evidenceCap -le 0) { $evidenceCap = 12 }
    $kept = @($Evidence | Where-Object { $null -ne $_ })
    if ($kept.Count -gt $evidenceCap) { $kept = @($kept[0..($evidenceCap - 1)]) }
    if (-not $PSBoundParameters.ContainsKey('Code') -and $null -ne $Step) { $Code = [string]$Step.Code }
    $codeInfo = Get-ITCodeInfo -Code $Code -Knowledge $Context.Knowledge -Flow $flowId
    # A meaning taken from more than one page ('seeAlso' in the data) shows all of them, the code's own page first.
    if ($null -ne $codeInfo -and @($codeInfo.SeeAlso).Count -gt 0) {
        foreach ($name in @($codeInfo.Reference) + @($codeInfo.SeeAlso)) {
            if (-not $name -or ($references | Where-Object { $_.Key -eq $name })) { continue }
            $reference = Get-ITPropertyValue $Context.Knowledge.References $name
            if ($null -ne $reference) { $references += [pscustomobject]@{ Key = $name; Title = [string](Get-ITPropertyValue $reference 'title'); Url = [string](Get-ITPropertyValue $reference 'url'); Checked = [string](Get-ITPropertyValue $reference 'checked'); ThirdParty = [bool](Get-ITPropertyValue $reference 'thirdParty') } }
        }
    }
    # What to do about the code comes first; a rule that already says the same keeps its own order.
    $recommendations = [System.Collections.Generic.List[string]]::new()
    foreach ($text in @(Get-ITPropertyList $rule 'recommendations')) { $recommendations.Add((Expand-ITFindingText -Template ([string]$text) -Values $Values)) }
    if ($null -ne $codeInfo -and $codeInfo.Action -and -not $recommendations.Contains($codeInfo.Action)) { $recommendations.Insert(0, $codeInfo.Action) }
    [pscustomobject]@{
        PSTypeName    = 'IntuneTroubleshooter.Finding'
        Id            = $null
        Rule          = $RuleId
        RuleVersion   = [int](Get-ITPropertyValue $rule 'version')
        Severity      = [string](Get-ITPropertyValue $rule 'severity')
        Confidence    = $Confidence
        State         = $(if ($null -ne $Presence) { $Presence.State } else { 'cannotTell' })
        StateWhy      = $(if ($null -ne $Presence) { $Presence.Why })
        # Schema 0.14.0: the state in words of its own (Set-ITUpdateStanding), else nothing.
        StateLabel    = $(if ($null -ne $Presence) { Get-ITPropertyValue $Presence 'Label' })
        Title         = Expand-ITFindingText -Template ([string](Get-ITPropertyValue $rule 'title')) -Values $Values
        WhatHappened  = Expand-ITFindingText -Template ([string](Get-ITPropertyValue $rule 'whatHappened')) -Values $Values
        WhyItMatters  = Expand-ITFindingText -Template ([string](Get-ITPropertyValue $rule 'whyItMatters')) -Values $Values
        LikelyCauses  = @($LikelyCauses)
        Recommendations = $recommendations.ToArray()
        References    = $references
        Flow          = $flowId
        Step          = $(if ($null -ne $Step) { $Step.Id })
        StepLabel     = $(if ($null -ne $Step) { $Step.Label })
        Zone          = $(if ($null -ne $Step) { $Step.DrawZone })
        Placed        = $Placed
        InstanceKey   = $(if ($null -ne $Instance) { $Instance.Key })
        Subject       = $(if ($null -ne $Instance) { $Instance.Label })
        Occurrences   = $Occurrences
        FirstSeenUtc  = $FirstSeenUtc
        LastSeenUtc   = $LastSeenUtc
        Evidence      = $kept
        # Schema 0.4.0: where the finding comes from (Flow, or Facts for a fact finding), the fact category, the setting
        # it concerns and the fact findings it holds (Merge-ITFactFinding fills the last three when one joins it).
        Origin        = 'Flow'
        Category      = $null
        Setting       = $null
        FactFindings  = [string[]]@()
        # Schema 0.8.0: the title in parts, what went wrong without the name, and the error code with its meaning.
        Problem       = New-ITFindingProblem ([string](Get-ITPropertyValue $rule 'problem')) ([string](Get-ITPropertyValue $rule 'problems'))
        ErrorCode     = New-ITFindingCode -Info $codeInfo
    }
}

function New-ITLikelyCause {
    <#
    .SYNOPSIS
        A likely cause with its confidence and the checks that would confirm or rule it out.
    .DESCRIPTION
        A check that names a reference carries its title and address too: a cause chain has no list of references of its own,
        so the report could show only the key.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Creates an in-memory object only.')]
    [CmdletBinding()]
    param([Parameter(Mandatory)][string] $Text, [Parameter(Mandatory)][string] $Confidence, [string] $Basis, [string] $Reference, [string[]] $FurtherChecks = @(), $Context)
    $checks = @(foreach ($name in $FurtherChecks) {
            $check = Get-ITPropertyValue $Context.Knowledge.FurtherChecks $name
            if ($null -eq $check) { $Context.Limits.Add("The further check '$name' is not defined in AnalysisRules.json furtherChecks; a cause is shown without it."); continue }
            $key = [string](Get-ITPropertyValue $check 'reference')
            $source = $(if ($key) { Get-ITPropertyValue $Context.Knowledge.References $key })
            if ($key -and $null -eq $source) { $Context.Limits.Add("The further check '$name' names the reference '$key', which is not defined."); $key = '' }
            [pscustomobject]@{
                Key            = $name
                Title          = [string](Get-ITPropertyValue $check 'title')
                Text           = [string](Get-ITPropertyValue $check 'text')
                Reference      = $key
                ReferenceTitle = [string](Get-ITPropertyValue $source 'title')
                ReferenceUrl   = [string](Get-ITPropertyValue $source 'url')
            }
        })
    [pscustomobject]@{ Text = $Text; Confidence = $Confidence; Basis = $Basis; Reference = $Reference; FurtherChecks = $checks }
}

function Get-ITCodeCause {
    <#
    .SYNOPSIS
        The likely cause a documented code states, at the confidence of the record that carries it.
    #>
    [CmdletBinding()]
    param([AllowNull()][string] $Code, [Parameter(Mandatory)] $Context, [string] $Confidence = 'High confidence', [string] $What = 'The code', [AllowNull()][string] $Flow)
    $info = Get-ITCodeInfo -Code $Code -Knowledge $Context.Knowledge -Flow $Flow
    if ($null -eq $info -or -not $info.Meaning) { return }
    # 'The installer returned 1618 (ERROR_INSTALL_ALREADY_RUNNING): Another installation is already in progress.'
    $shown = $info.Code
    if ($info.Hex -and $info.Hex -ne $info.Code.ToLowerInvariant()) { $shown = "$($info.Code) ($($info.Hex))" }
    $named = $(if ($info.Name) { ", $($info.Name): " } else { ': ' })
    New-ITLikelyCause -Text "$What $shown$named$($info.Meaning)$(if ($info.Detail) { " $($info.Detail)" })" -Confidence $Confidence -Basis 'Documented code in the record' -Reference $info.Reference -Context $Context
}

function Get-ITUserTokenCause {
    <#
    .SYNOPSIS
        Time rule userTokenBeforeContent (AnalysisRules.json timeRules, ADR-0010): an IME user token failure in the
        windowMinutes before a content failure (or in the same few seconds: registry times are whole seconds) is a
        Possible cause, with further checks. Nothing when there is no such record, no failure time, or no rule.
    .NOTES
        Regression: the link was made without a named rule (5 minutes either side, in code), and never for an app known
        only from the registry, which is how package C's content failure is known.
    #>
    [CmdletBinding()]
    param([AllowNull()] $FailureUtc, [Parameter(Mandatory)] $Context)
    if ($FailureUtc -isnot [datetime]) { return }
    $rule = Get-ITPropertyValue $Context.Knowledge.TimeRules 'userTokenBeforeContent'
    $window = [double](Get-ITPropertyValue $rule 'windowMinutes')
    if ($window -le 0) { return }
    $found = $null
    foreach ($match in (Get-ITPatternMatchList -Index $Context.Index -PatternId 'ime.usertoken.fail')) {
        if ($match.TimeUtc -isnot [datetime]) { continue }
        $seconds = ($FailureUtc - $match.TimeUtc).TotalSeconds
        if ($seconds -ge -5 -and $seconds -le $window * 60) { $found = $match }
    }
    if ($null -eq $found) { return }
    $at = $found.TimeUtc.ToString('yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture)
    New-ITLikelyCause -Text "A request of the Intune Management Extension for a user session went without a user token at $at UTC, shortly before the content request failed; without a token the content request is refused." -Confidence 'Possible' -Basis "Time only: rule userTokenBeforeContent (a user token failure within $window minutes before the failure; the records share no ID)" -FurtherChecks 'userToken', 'network' -Context $Context
}

function Get-ITAgentTokenFinding {
    <#
    .SYNOPSIS
        The Intune agent got no token for the signed-in user: IME-003 when Microsoft Entra ID says that the app is disabled,
        IME-004 when it says something else or the log does not say.
    .DESCRIPTION
        Judged over the whole log and not per request: requests of the device can go on while no user gets a token, so a
        request that worked does not show that this is over. Only a later token for the same app does.

        AADSTS7000112 is what proves a disabled app. It is on the first ime.token.reason after the failure on the same
        thread. The agent then asks again for Microsoft Graph, and that failure (3399614476) can have another reason or
        none in the log: within a minute of a refused disabled app, for the same app, it is part of the same failure.

        3399614476 (0xCAA2000C) alone says that the request needs user interaction, which multifactor authentication and
        Conditional Access cause too, so IME-004 names the disabled app as Possible only, and not at all when the log gives
        another reason. Other codes are not judged: the flow lists them as unrecognised.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Instance, [Parameter(Mandatory)] $Context)
    $failures = @(foreach ($match in (Get-ITPatternMatchList -Index $Context.Index -PatternId 'ime.token.fail')) { if ([string]$match.Captures['errorCode'] -match '^33996144(?:65|76)$') { $match } })
    if ($failures.Count -eq 0) { return }
    $reasons = Get-ITPatternMatchList -Index $Context.Index -PatternId 'ime.token.reason'
    $tokens = Get-ITPatternMatchList -Index $Context.Index -PatternId 'ime.token.ok'
    $step = Find-ITItemById -List $Instance.Deciding.Steps -Value 'token'

    $entries = @(foreach ($failure in $failures) {
            # The reason follows on the same thread; other threads can write between the two, but not many records.
            $reason = $null
            foreach ($candidate in $reasons) {
                if ($candidate.Source -ne $failure.Source -or $candidate.Thread -ne $failure.Thread -or $candidate.Seq -le $failure.Seq -or $candidate.Seq - $failure.Seq -gt 20) { continue }
                $between = $false
                foreach ($other in $failures) { if ($other.Source -eq $failure.Source -and $other.Thread -eq $failure.Thread -and $other.Seq -gt $failure.Seq -and $other.Seq -lt $candidate.Seq) { $between = $true } }
                if (-not $between) { $reason = $candidate }
                break
            }
            $said = $(if ($null -ne $reason) { [string]$reason.Captures['reason'] })
            [pscustomobject]@{ Failure = $failure; Reason = $reason; Said = $said; Disabled = ($said -eq 'AADSTS7000112'); App = ([string]$failure.Captures['clientId']).ToLowerInvariant() }
        })
    $groups = [ordered]@{}
    foreach ($entry in $entries) {
        $disabled = $entry.Disabled
        if (-not $disabled -and $entry.Failure.TimeUtc -is [datetime]) {
            foreach ($other in $entries) {
                if ($other.Disabled -and $other.App -eq $entry.App -and $other.Failure.TimeUtc -is [datetime] -and [Math]::Abs(($entry.Failure.TimeUtc - $other.Failure.TimeUtc).TotalSeconds) -le 60) { $disabled = $true; break }
            }
        }
        $key = $(if ($disabled) { "$($entry.App)|disabled" } else { "$($entry.App)|$($entry.Failure.Captures['errorCode'])|$($entry.Said)" })
        if (-not $groups.Contains($key)) { $groups[$key] = [pscustomobject]@{ Disabled = $disabled; Entries = [System.Collections.Generic.List[object]]::new() } }
        $groups[$key].Entries.Add($entry)
    }
    foreach ($group in $groups.Values) {
        $set = $group.Entries.ToArray()
        $first = $set[0].Failure
        $last = $set[$set.Count - 1].Failure
        $later = $null
        foreach ($token in $tokens) { if ($token.SortKey -gt $last.SortKey -and [string]$token.Captures['clientId'] -eq $set[0].App) { $later = $token; break } }
        $presence = $(if ($null -ne $later) { [pscustomobject]@{ State = 'recovered'; Why = 'The agent got a token for the same app afterwards.' } }
            else { [pscustomobject]@{ State = 'stillPresent'; Why = 'The log has no token for the same app after the last failure.' } })
        $stamp = { param($Match) $Match.TimeUtc.ToString('yyyy-MM-dd HH:mm', [Globalization.CultureInfo]::InvariantCulture) }
        $values = @{ appId = $set[0].App; countText = $(if ($set.Count -gt 1) { ", $($set.Count) requests$(if ($first.TimeUtc -is [datetime] -and $last.TimeUtc -is [datetime]) { " between $(& $stamp $first) and $(& $stamp $last) UTC" })" }) }
        # The newest failures with their reasons, each pair in the order of the log.
        $newest = @($set | Select-Object -Last 3)
        $evidence = @(foreach ($entry in $newest) {
                New-ITAnalysisEvidence -Match $entry.Failure -Link 'threadSequence'
                if ($null -ne $entry.Reason) { New-ITAnalysisEvidence -Match $entry.Reason -Link 'threadSequence' }
            })
        $common = @{ Context = $Context; Instance = $Instance; Step = $step; Presence = $presence; Occurrences = $set.Count; FirstSeenUtc = $first.TimeUtc; LastSeenUtc = $last.TimeUtc }
        if ($group.Disabled) {
            $name = $null
            foreach ($entry in $set) { if ($entry.Disabled) { $named = $entry.Reason; if ($named.Captures['appName']) { $name = Format-ITFoundValue ([string]$named.Captures['appName']) } } }
            # The app the answer names is the one that is disabled; the asking app when the answer names none.
            if ($named.Captures['appId']) { $values['appId'] = ([string]$named.Captures['appId']).ToLowerInvariant() }
            $values['app'] = $(if ($name) { $name } else { $values['appId'] })
            # The evidence shows the answer that proves it, even when the newest failures have none.
            if (-not ($newest | Where-Object { $_.Disabled })) { $evidence = @(New-ITAnalysisEvidence -Match $named -Link 'threadSequence') + $evidence }
            $causes = @(Get-ITCodeCause -Code 'AADSTS7000112' -Context $Context -What 'Microsoft Entra ID answered')
            New-ITFinding -RuleId 'IME-003' -Values $values -Confidence 'High confidence' -Code 'AADSTS7000112' -LikelyCauses $causes -Evidence $evidence @common
            continue
        }
        $code = [string]$last.Captures['errorCode']
        $said = $set[0].Said
        $values['codeText'] = Format-ITCodeText -Code $code -Knowledge $Context.Knowledge -Flow 'imeCheckIn'
        $values['reasonText'] = $(if ($said) { " Microsoft Entra ID gave the reason $said." } else { ' The log does not hold the reason Microsoft Entra ID gave.' })
        $causes = @(Get-ITCodeCause -Code $code -Context $Context -Flow 'imeCheckIn')
        if (-not $said) {
            $causes += New-ITLikelyCause -Text "The app the agent signs in with ($($values['appId'])) is disabled in the tenant. The same code is seen then, and it stops every user." -Confidence 'Possible' -Basis 'The code alone does not tell this from multifactor authentication or Conditional Access' -Reference 'appDisabled' -FurtherChecks 'agentApp' -Context $Context
        }
        $causes += New-ITLikelyCause -Text 'The user has to do something before a token is given, such as multifactor authentication, or a Conditional Access policy stopped the sign-in.' -Confidence 'Possible' -Basis 'What Microsoft gives this kind of error for' -FurtherChecks 'signInLogs' -Context $Context
        New-ITFinding -RuleId 'IME-004' -Values $values -Confidence 'High confidence' -Code $code -LikelyCauses $causes -Evidence $evidence @common
    }
}

function Read-ITScriptFailureDetail {
    <#
    .SYNOPSIS
        Reads the JSON in a platform script's '[PowerShell] Fail, the details are {...}' record.
    .DESCRIPTION
        Seen (agent 1.108.101.0): Version 1, SigningCode, EncryptionCode, SigningMsg, EncryptMsg and ExecutionMsg, where
        ExecutionMsg holds the script's error output. ExitCode and ErrorDetails are read too if a later agent writes them.
        A record that is not JSON (cut by another thread's record) is read field by field. A missing ExecutionMsg, an
        unknown Version, or text that cannot be read at all is returned as unrecognised, never guessed.
    #>
    [CmdletBinding()]
    param([AllowEmptyString()][string] $Message)
    $unrecognised = [System.Collections.Generic.List[object]]::new()
    $exitCode = $null
    $errorText = $null
    $start = $Message.IndexOf('{')
    $parsed = $null
    if ($start -ge 0) {
        try { $parsed = ConvertFrom-ITJson -Text $Message.Substring($start) }
        # Expected, not a failure: a record cut by another thread's record is not JSON. It is then read field by field
        # below, and what cannot be read that way is returned as unrecognised ('format').
        catch { $parsed = $null }
    }
    if ($null -ne $parsed -and $parsed -is [System.Management.Automation.PSCustomObject]) {
        $version = Get-ITPropertyValue $parsed 'Version'
        if ([string]$version -ne '1') { $unrecognised.Add([pscustomobject]@{ Field = 'Version'; Value = (Format-ITFoundValue ([string]$version)) }) }
        $value = Get-ITPropertyValue $parsed 'ExitCode'
        if ($null -ne $value) { $exitCode = [string]$value }
        foreach ($name in 'ExecutionMsg', 'ErrorDetails') {
            $value = Get-ITPropertyValue $parsed $name
            if ($null -ne $value -and [string]$value -ne '') { $errorText = [string]$value; break }
        }
        if ($null -eq (Get-ITPropertyValue $parsed 'ExecutionMsg') -and $null -eq (Get-ITPropertyValue $parsed 'ErrorDetails')) {
            $names = @(foreach ($property in $parsed.PSObject.Properties) { $property.Name }) -join ','
            $unrecognised.Add([pscustomobject]@{ Field = 'ExecutionMsg'; Value = "missing; fields: $(Format-ITFoundValue $names)" })
        }
    }
    else {
        if ($Message -match '"ExitCode":(-?\d+)') { $exitCode = $Matches[1] }
        if ($Message -match '"(?:ExecutionMsg|ErrorDetails)":"((?:[^"\\]|\\.)*)') {
            $errorText = $Matches[1] -replace '\\r\\n|\\n', ' ' -replace '\\"', '"' -replace '\\\\', '\'
        }
        else { $unrecognised.Add([pscustomobject]@{ Field = 'format'; Value = (Format-ITFoundValue $Message) }) }
    }
    if ($null -ne $errorText) { $errorText = ($errorText -replace '\s+', ' ').Trim() }
    [pscustomobject]@{ ExitCode = $exitCode; ErrorText = $errorText; Unrecognised = $unrecognised.ToArray() }
}

function Get-ITStepTime {
    <#
    .SYNOPSIS
        First and last time of an evaluated step's evidence.
    #>
    [CmdletBinding()]
    param($Step, $Result)
    $first = $null; $last = $null
    if ($null -ne $Step) { $first = $Step.FirstUtc; $last = $Step.LastUtc }
    if ($null -eq $last -and $null -ne $Result) { $first = $Result.StartUtc; $last = $Result.EndUtc }
    , @($first, $last)
}

function Get-ITInstanceFinding {
    <#
    .SYNOPSIS
        The findings of one evaluated instance, by flow.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Instance, [Parameter(Mandatory)] $Context)
    $deciding = $Instance.Deciding
    if ($null -eq $deciding -and -not $Instance.Extra['RegistryOnly']) { return }
    $presence = Get-ITInstancePresence -Instance $Instance -Context $Context
    $Instance.Presence = $presence.State
    $Instance.PresenceWhy = $presence.Why
    $Instance.PresenceLabel = Get-ITPropertyValue $presence 'Label'
    $knowledge = $Context.Knowledge
    $failing = $null
    if ($null -ne $deciding) { $failing = $deciding.FailingStep }
    $label = $Instance.Label
    switch ($Instance.Flow.Id) {
        'win32App' {
            if ($Instance.Extra['RegistryOnly']) {
                if ($Instance.Outcome -ne 'Failed') { return }
                $code = $Instance.Extra['RegistryCode']
                $values = @{ app = $label; codeText = (Format-ITCodeText -Code $code -Knowledge $knowledge); timeText = $Instance.Extra['RegistryWrittenText'] }
                $causes = @(Get-ITCodeCause -Code $code -Context $Context -Confidence 'Confirmed' -What 'The error code')
                $step = $Instance.Extra['CurrentStep']
                if ($null -ne $step -and $step.Id -eq 'content') { $causes += @(Get-ITUserTokenCause -FailureUtc $Instance.Extra['RegistryWrittenUtc'] -Context $Context) }
                return New-ITFinding -RuleId 'W32-006' -Context $Context -Values $values -Instance $Instance -Step $Instance.Extra['CurrentStep'] -Confidence 'Confirmed' -Presence $presence -Evidence $Instance.Extra['RegistryEvidence'] -LikelyCauses $causes -LastSeenUtc $Instance.Extra['RegistryWrittenUtc'] -Code $code -Placed $(if ($null -ne $Instance.Extra['CurrentStep']) { 'failed step found' } else { 'flow only' })
            }
            $current = $Instance.Extra['CurrentStep']
            $times = Get-ITStepTime -Step $current -Result $deciding
            switch ($Instance.Outcome) {
                'Failed' {
                    $code = $failing.Code
                    if (-not $code) { foreach ($stepResult in $deciding.Steps) { if ($stepResult.Id -eq 'returnCode' -and $stepResult.Code) { $code = $stepResult.Code } } }
                    $values = @{ app = $label; stepLabel = $failing.Label; codeText = (Format-ITCodeText -Code $code -Knowledge $knowledge) }
                    $causes = [System.Collections.Generic.List[object]]::new()
                    foreach ($cause in @(Get-ITCodeCause -Code $code -Context $Context -Confidence $failing.Confidence -What 'The installer returned')) { $causes.Add($cause) }
                    if ($failing.Id -eq 'content') { foreach ($cause in @(Get-ITUserTokenCause -FailureUtc $failing.LastUtc -Context $Context)) { $causes.Add($cause) } }
                    if ($failing.Zone -eq 'network' -or $failing.DrawZone -eq 'network') { $causes.Add((New-ITLikelyCause -Text 'The download path (network or Delivery Optimization) stopped the content.' -Confidence 'Possible' -Basis 'Step in the network zone' -FurtherChecks 'network', 'deliveryOptimization', 'doctorDo' -Context $Context)) }
                    $ruleId = $(if ($failing.Id -eq 'detectAfter') { 'W32-003' } else { 'W32-001' })
                    return New-ITFinding -RuleId $ruleId -Context $Context -Values $values -Instance $Instance -Step $failing -Confidence $failing.Confidence -Presence $presence -Evidence (Get-ITStepEvidence -Step $failing) -LikelyCauses $causes.ToArray() -Occurrences ([Math]::Max(1, @($Instance.Loops | Where-Object { $_.Kind -eq 'outer' } | ForEach-Object { $_.Count } | Measure-Object -Maximum).Maximum)) -Code $code -FirstSeenUtc $times[0] -LastSeenUtc $times[1]
                }
                'InProgress' {
                    if ($null -eq $current) { return }
                    $values = @{ app = $label; stepLabel = $current.Label; count = $(if ($current.Loop) { $current.Loop.Count }); codeText = (Format-ITCodeText -Code $current.Code -Knowledge $knowledge) }
                    if ($current.Id -eq 'returnCode' -or ($current.State -eq 'repeating' -and $current.Id -eq 'install')) {
                        $returnStep = $null
                        foreach ($stepResult in $deciding.Steps) { if ($stepResult.Id -eq 'returnCode') { $returnStep = $stepResult } }
                        if ($null -eq $returnStep) { $returnStep = $current }
                        $code = $null
                        if ($null -ne $returnStep -and $returnStep.Code) { $code = $returnStep.Code }
                        else { foreach ($stepResult in $deciding.Steps) { if ($stepResult.Code) { $code = $stepResult.Code } } }
                        $exitCodes = @(foreach ($attempt in $Instance.Attempts) { if ($attempt.Index -eq $deciding.Index) { foreach ($item in $attempt.Items) { if ($item.M.PatternId -eq 'w32.exit') { $item.M.Captures['exitCode'] } } } })
                        if (-not $code -and $exitCodes.Count) { $code = $exitCodes[-1] }
                        $values['codeText'] = Format-ITCodeText -Code $code -Knowledge $knowledge
                        $values['count'] = $(if ($returnStep.Loop) { $returnStep.Loop.Count } elseif ($current.Loop) { $current.Loop.Count } else { 1 })
                        $causes = @(Get-ITCodeCause -Code $code -Context $Context -Confidence 'High confidence' -What 'The installer returned')
                        return New-ITFinding -RuleId 'W32-002' -Context $Context -Values $values -Instance $Instance -Step $(if ($returnStep.State -eq 'repeating') { $returnStep } else { $current }) -Confidence 'High confidence' -Presence $presence -Evidence $(if ($returnStep.Records) { Get-ITStepEvidence -Step $returnStep } else { Get-ITStepEvidence -Step $current }) -LikelyCauses $causes -Occurrences $values['count'] -Code $code -FirstSeenUtc $times[0] -LastSeenUtc $times[1]
                    }
                    $waiting = $false
                    foreach ($hit in $current.Hits) { if ($hit.Item.M.PatternId -eq 'w32.dl.pendingMI') { $waiting = $true } }
                    $lastHit = $(if ($current.Hits.Count) { $current.Hits[$current.Hits.Count - 1].Item.M.PatternId })
                    if ($waiting -and $lastHit -eq 'w32.dl.pendingMI') {
                        return New-ITFinding -RuleId 'W32-004' -Context $Context -Values $values -Instance $Instance -Step $current -Code '' -Confidence 'Confirmed' -Presence $presence -Evidence (Get-ITStepEvidence -Step $current) -FirstSeenUtc $times[0] -LastSeenUtc $times[1]
                    }
                    $causes = @()
                    if ($current.Id -eq 'download') { $causes = @(New-ITLikelyCause -Text 'The download was still running or had stalled at collection.' -Confidence 'Possible' -Basis 'Download in progress at the end of the log' -FurtherChecks 'network', 'deliveryOptimization', 'doctorDo' -Context $Context) }
                    return New-ITFinding -RuleId 'W32-005' -Context $Context -Values $values -Instance $Instance -Step $current -Code '' -Confidence $current.Confidence -Presence $presence -Evidence (Get-ITStepEvidence -Step $current) -LikelyCauses $causes -FirstSeenUtc $times[0] -LastSeenUtc $times[1]
                }
            }
        }
        'lobApp' {
            $duplicateText = ''
            if ($Instance.Extra['Duplicates']) { $duplicateText = " The same product code was also delivered as $(@($Instance.Extra['Duplicates']) -join ', ') (the same code with other braces); this failure may concern a duplicate delivery." }
            if ($Instance.Outcome -eq 'Failed') {
                $count = $(if ($failing.Loop) { $failing.Loop.Count } else { 1 })
                $logPath = $null
                foreach ($hit in $failing.Hits) { if ($hit.Item.M.PatternId -eq 'lob.install.fail') { $logPath = $hit.Item.M.Captures['logPath'] } }
                $values = @{ app = $label; codeText = (Format-ITCodeText -Code $failing.Code -Knowledge $knowledge); countText = $(if ($count -gt 1) { ", $count times" }); duplicateText = $duplicateText; logPath = $logPath }
                $causes = @(Get-ITCodeCause -Code $failing.Code -Context $Context -Confidence $failing.Confidence -What 'Windows Installer returned')
                $times = Get-ITStepTime -Step $failing -Result $deciding
                return New-ITFinding -RuleId 'LOB-001' -Context $Context -Values $values -Instance $Instance -Step $failing -Confidence $failing.Confidence -Presence $presence -Evidence (Get-ITStepEvidence -Step $failing) -LikelyCauses $causes -Occurrences $count -FirstSeenUtc $times[0] -LastSeenUtc $times[1]
            }
            $current = $Instance.Extra['CurrentStep']
            if ($null -ne $current -and $current.Id -eq 'policy' -and $Instance.Outcome -eq 'NoOutcome') {
                $Instance.Presence = 'cannotTell'
                $times = Get-ITStepTime -Step $current -Result $deciding
                return New-ITFinding -RuleId 'LOB-002' -Context $Context -Values @{ app = $label; duplicateText = $duplicateText } -Instance $Instance -Step $current -Confidence $current.Confidence -Presence ([pscustomobject]@{ State = 'cannotTell'; Why = 'No later record for the delivery.' }) -Evidence (Get-ITStepEvidence -Step $current) -Placed 'flow only' -FirstSeenUtc $times[0] -LastSeenUtc $times[1]
            }
        }
        'platformScript' {
            if ($Instance.Outcome -ne 'Failed') { return }
            $stderr = ''
            $exitCode = [string]$failing.Code
            $details = $null
            foreach ($attempt in $Instance.Attempts) { if ($attempt.Index -eq $deciding.Index) { foreach ($item in $attempt.Items) { if ($item.M.PatternId -eq 'ps.fail.details') { $details = $item.M } } } }
            $causes = [System.Collections.Generic.List[object]]::new()
            $evidence = Get-ITStepEvidence -Step $failing
            if ($null -ne $details) {
                $detail = Read-ITScriptFailureDetail -Message ([string]$details.Record.Message)
                $stderr = ' The agent recorded error details for the run'
                if ($null -ne $detail.ExitCode) { $stderr += " (exit code $($detail.ExitCode))"; $exitCode = [string]$detail.ExitCode }
                $stderr += '.'
                if ($detail.ErrorText) {
                    $basis = 'Error output on the same thread as the result'
                    if ($null -ne $detail.ExitCode) { $basis += " (exit code $($detail.ExitCode))" }
                    $causes.Add((New-ITLikelyCause -Text 'The script wrote to the error stream. The agent reports a run with error output as Failed, even when the script exits with 0.' -Confidence 'High confidence' -Basis $basis -Reference 'platformScripts' -Context $Context))
                    $causes.Add((New-ITLikelyCause -Text "Error output: $(Format-ITFoundValue $detail.ErrorText 300)" -Confidence 'High confidence' -Basis 'Error details on the same thread' -Context $Context))
                }
                # Findings are made after the instances' unrecognised values were gathered: add these to the result's too.
                foreach ($problem in $detail.Unrecognised) {
                    $entry = [pscustomobject]@{ Pattern = 'ps.fail.details'; Field = $problem.Field; Value = $problem.Value; Source = $details.Source; Flow = $Instance.Flow.Id }
                    $Instance.Unrecognised.Add($entry)
                    $Context.Index.Unrecognised.Add($entry)
                }
                $evidence += New-ITAnalysisEvidence -Match $details -Link 'threadSequence'
            }
            $maxRun = ''
            if ($null -ne $Instance.Extra['MaxRun']) { $maxRun = ' The agent then stopped retrying: the script used up its retries.' }
            $result = 'Failed'
            foreach ($hit in $failing.Hits) { if ($hit.Item.M.Captures['result']) { $result = [string]$hit.Item.M.Captures['result'] } }
            $values = @{ script = $label; result = $result; stderrText = $stderr; maxRunText = $maxRun }
            $times = Get-ITStepTime -Step $failing -Result $deciding
            return New-ITFinding -RuleId 'PS-001' -Context $Context -Values $values -Instance $Instance -Step $failing -Confidence $failing.Confidence -Presence $presence -Evidence $evidence -LikelyCauses $causes.ToArray() -Occurrences ([Math]::Max(1, $Instance.Attempts.Count)) -Code $exitCode -FirstSeenUtc $times[0] -LastSeenUtc $times[1]
        }
        'remediation' {
            if ($Instance.Outcome -ne 'Failed') { return }
            $ruleId = switch ($failing.Id) { 'postDetect' { 'HS-001' } 'remediate' { 'HS-002' } default { 'HS-003' } }
            $outer = @($Instance.Loops | Where-Object { $_.Kind -eq 'outer' -and $_.Step -eq $failing.Id })
            $count = $(if ($outer.Count) { $outer[0].Count } else { 1 })
            $values = @{ script = $label; codeText = (Format-ITCodeText -Code $failing.Code -Knowledge $knowledge); code = $failing.Code; countText = $(if ($count -gt 1) { ", in $count runs" }) }
            $times = Get-ITStepTime -Step $failing -Result $deciding
            return New-ITFinding -RuleId $ruleId -Context $Context -Values $values -Instance $Instance -Step $failing -Confidence $failing.Confidence -Presence $presence -Evidence (Get-ITStepEvidence -Step $failing) -Occurrences $count -FirstSeenUtc $(if ($outer.Count) { $outer[0].FirstUtc } else { $times[0] }) -LastSeenUtc $times[1]
        }
        'cspPolicy' {
            if ($Instance.Outcome -ne 'Failed') { return }
            $failedAttempts = @($Instance.Results | Where-Object { $null -ne $_.FailingStep -and $_.FailingStep.State -eq 'failed' })
            $count = $failedAttempts.Count + [int]$Instance.Extra['AttemptsNotEvaluated']
            $values = @{ key = $label; codeText = (Format-ITCodeText -Code $failing.Code -Knowledge $knowledge); countText = $(if ($count -gt 1) { ", in $count attempts" }) }
            $times = Get-ITStepTime -Step $failing -Result $deciding
            return New-ITFinding -RuleId 'CSP-001' -Context $Context -Values $values -Instance $Instance -Step $failing -Confidence $failing.Confidence -Presence $presence -Evidence (Get-ITStepEvidence -Step $failing) -Occurrences $count -FirstSeenUtc $(if ($failedAttempts.Count) { $failedAttempts[0].StartUtc } else { $times[0] }) -LastSeenUtc $times[1]
        }
        'windowsUpdate' {
            $notKept = $Instance.Extra['NotKept']
            if ($null -ne $notKept) {
                # Recorded as installed, but Windows does not have its build (Set-ITUpdateStanding).
                $day = { param([datetime] $Time) $Time.ToString('d MMM yyyy', [Globalization.CultureInfo]::InvariantCulture) }
                $later = $null
                $last = $notKept.Success.TimeUtc
                if ($null -ne $failing -and $failing.State -eq 'failed' -and $failing.LastUtc -gt $last) { $last = $failing.LastUtc; $later = " Windows Update tried it again, and it last failed on $(& $day $last)$(Format-ITCodeText -Code $failing.Code -Knowledge $knowledge)." }
                $values = @{ update = $label; successDay = (& $day $notKept.Success.TimeUtc); build = $notKept.Build; expected = $notKept.Expected; laterText = $later }
                $step = $(if ($null -ne $failing) { $failing } else { Find-ITItemById -List $deciding.Steps -Value 'install' })
                $proof = @((New-ITAnalysisEvidence -Match $notKept.Success -Link 'sharedId'), (New-ITAnalysisEvidence -Match $notKept.Boot -Link 'eventSequence')) + @(if ($later) { Get-ITStepEvidence -Step $failing })
                return New-ITFinding -RuleId 'WU-002' -Context $Context -Values $values -Instance $Instance -Step $step -Confidence 'High confidence' -Presence $presence -Evidence $proof -FirstSeenUtc $notKept.Success.TimeUtc -LastSeenUtc $last -Code $(if ($later) { $failing.Code })
            }
            if ($Instance.Outcome -ne 'Failed') { return }
            # An older version whose newer version fails too: that version's finding names it.
            if ($null -ne $Instance.Extra['Standing'] -and $Instance.Extra['Standing'].ReplacedBy) { return }
            $count = @($Instance.Results | Where-Object { $null -ne $_.FailingStep -and $_.FailingStep.State -eq 'failed' }).Count
            $values = @{ update = $label; codeText = (Format-ITCodeText -Code $failing.Code -Knowledge $knowledge); countText = $(if ($count -gt 1) { ", $count times" }) }
            $older = @($Instance.Extra['EarlierVersions'] | Where-Object { $null -ne $_ } | Sort-Object LastFailedUtc -Descending)
            if ($older.Count) { $values['earlierText'] = " Earlier versions failed too: $(@($older | ForEach-Object { "$($_.Name), last on $($_.LastFailedUtc.ToString('d MMM yyyy', [Globalization.CultureInfo]::InvariantCulture))" }) -join '; ')." }
            $causes = @(Get-ITCodeCause -Code $failing.Code -Context $Context -Confidence $failing.Confidence)
            $times = Get-ITStepTime -Step $failing -Result $deciding
            return New-ITFinding -RuleId $(if ($presence.State -eq 'earlier') { 'WU-003' } else { 'WU-001' }) -Context $Context -Values $values -Instance $Instance -Step $failing -Confidence $failing.Confidence -Presence $presence -Evidence (Get-ITStepEvidence -Step $failing) -LikelyCauses $causes -Occurrences $count -FirstSeenUtc $times[0] -LastSeenUtc $times[1]
        }
        { $_ -in 'mdmSync', 'imeCheckIn', 'enrollment' } {
            # One finding per failing step and code across the evaluated attempts.
            $ruleId = switch ($Instance.Flow.Id) { 'mdmSync' { 'SYNC-001' } 'imeCheckIn' { 'IME-001' } default { 'ENR-001' } }
            $groups = [ordered]@{}
            foreach ($result in $Instance.Results) {
                $step = $result.FailingStep
                if ($null -eq $step -or $step.State -ne 'failed') { continue }
                # A session or request still open at collection is not judged.
                if ($Instance.Flow.Id -ne 'enrollment' -and $result.Index -gt $Instance.Deciding.Index) { continue }
                # The agent got no token: Get-ITAgentTokenFinding (below) judges that over the whole log.
                if ($step.Id -eq 'token' -and $step.Hits.Count -gt 0 -and $step.Hits[$step.Hits.Count - 1].Rule.PatternId -eq 'ime.token.fail') { continue }
                # Enrollment: whether the set of events was an enrollment, a certificate renewal, or cannot be told
                # (Get-ITEnrollmentKind). An attempt made by hand in a test has no kind: an enrollment.
                $kind = ''
                $basis = ''
                if ($Instance.Flow.Id -eq 'enrollment') {
                    $attempt = (Find-ITItemById -List $Instance.Attempts -Value $result.Index -Property Index)
                    $kind = [string](Get-ITPropertyValue $attempt 'Kind')
                    $basis = [string](Get-ITPropertyValue $attempt 'Basis')
                    if (-not $kind) { $kind = $(if ([bool](Get-ITPropertyValue $attempt 'Renewal')) { 'Renewal' } else { 'Enrollment' }) }
                }
                $key = "$($step.Id)|$($step.Code)|$kind|$basis"
                $group = $groups[$key]
                if ($null -eq $group) { $group = [pscustomobject]@{ Step = $step; Results = ([System.Collections.Generic.List[object]]::new()); Kind = $kind; Basis = $basis }; $groups[$key] = $group }
                $group.Results.Add($result)
            }
            foreach ($group in $groups.Values) {
                $last = $group.Results[$group.Results.Count - 1]
                $step = (Find-ITItemById -List $last.Steps -Value $group.Step.Id)
                $count = $group.Results.Count
                # An attempt whose records have no time that could be read has no start or end: the period is then not given.
                $between = $(if ($group.Results[0].StartUtc -is [datetime] -and $last.EndUtc -is [datetime]) { " between $($group.Results[0].StartUtc.ToString('yyyy-MM-dd HH:mm', [Globalization.CultureInfo]::InvariantCulture)) and $($last.EndUtc.ToString('yyyy-MM-dd HH:mm', [Globalization.CultureInfo]::InvariantCulture)) UTC" } else { ' (the period is not known: the first or the last of them has no time that could be read)' })
                $values = @{ stepLabel = $step.Label; codeText = (Format-ITCodeText -Code $step.Code -Knowledge $knowledge -Flow $Instance.Flow.Id); countText = $(if ($count -gt 1) { ", $count times$between" }) }
                $groupPresence = $presence
                $thisRule = $ruleId
                if ($Instance.Flow.Id -ne 'enrollment') {
                    if ($last.Index -ne $Instance.Deciding.Index) { $groupPresence = [pscustomobject]@{ State = 'recovered'; Why = 'Later attempts succeeded.' } }
                }
                else {
                    # Whether the device enrolled in this attempt or a later one.
                    $enrolledAfter = $false
                    foreach ($attempt in $Instance.Attempts) { if ($attempt.Index -ge $last.Index -and (Get-ITAttemptPatternSet -Attempt $attempt).Contains('enr.ok')) { $enrolledAfter = $true } }
                    # A renewal, or a set that can be one: a later request or check-in decides; without a later request,
                    # the state the flow gives (still present, or cannot tell when the failure is old).
                    $laterDecides = $(if ($last.Index -ne $Instance.Deciding.Index) { [pscustomobject]@{ State = 'cannotTell'; Why = 'A renewal failure; later renewals or check-ins decide.' } }
                        elseif ($presence.State -eq 'stillPresent') { [pscustomobject]@{ State = 'stillPresent'; Why = 'It is the latest request in the log.' } }
                        else { $presence })
                    switch ($group.Kind) {
                        'Renewal' {
                            $thisRule = 'ENR-002'
                            $groupPresence = $laterDecides
                            $values['basisText'] = $(if ($group.Basis -eq 'EarlierEnrollment') { ' The device had enrolled before it, so it was a renewal of the device certificate.' } else { ' The device is enrolled in Intune, so it was a renewal of the device certificate.' })
                        }
                        'Unknown' {
                            $thisRule = 'ENR-003'
                            $groupPresence = $laterDecides
                            if ($last.Index -ne $Instance.Deciding.Index) { $groupPresence = [pscustomobject]@{ State = 'cannotTell'; Why = 'Whether this was an enrollment is not known; later requests or check-ins decide.' } }
                            $values['basisText'] = $(if ($group.Basis -eq 'OtherProduct') { ' Another product manages the device, so the package cannot tell whether this was a renewal of that product''s certificate or a failed enrollment in Intune.' }
                                elseif ($group.Basis -eq 'RemovedSince') { ' The device had enrolled before it and is not enrolled in Intune now, so this was a renewal of the device certificate before the enrollment was removed, or a failed attempt to enroll again.' }
                                else { ' The package does not say whether the device is enrolled. If it is, this was a renewal of the device certificate; if it never enrolled, this was a failed enrollment.' })
                        }
                        default {
                            if ($enrolledAfter) { $groupPresence = [pscustomobject]@{ State = 'recovered'; Why = 'The device enrolled afterwards.' } }
                            elseif ($group.Basis -eq 'NotEnrolled') { $groupPresence = [pscustomobject]@{ State = 'stillPresent'; Why = 'The device is not enrolled in Intune.' } }
                            $values['afterText'] = $(if ($enrolledAfter) { ', and the device enrolled afterwards' } else { ' and no successful enrollment followed it' })
                            if ($group.Basis -eq 'NotEnrolled') { $values['basisText'] = ' The package shows no enrollment in Intune on the device, so this was an enrollment and not a renewal of the device certificate.' }
                        }
                    }
                }
                $thisRule = Get-ITCodeFindingRule -RuleId $thisRule -Code $step.Code -Knowledge $knowledge
                $causes = @(Get-ITCodeCause -Code $step.Code -Context $Context -Confidence $step.Confidence -Flow $Instance.Flow.Id)
                if ($step.DrawZone -eq 'network') { $causes += New-ITLikelyCause -Text 'The network path to the service (proxy, DNS, firewall, TLS inspection) stopped the request.' -Confidence 'Possible' -Basis 'Step in the network zone' -FurtherChecks 'network' -Context $Context }
                New-ITFinding -RuleId $thisRule -Context $Context -Values $values -Instance $Instance -Step $step -Confidence $step.Confidence -Presence $groupPresence -Evidence (Get-ITStepEvidence -Step $step) -LikelyCauses $causes -Occurrences $count -FirstSeenUtc $group.Results[0].StartUtc -LastSeenUtc $last.EndUtc
            }
            if ($Instance.Flow.Id -eq 'imeCheckIn') { Get-ITAgentTokenFinding -Instance $Instance -Context $Context }
        }
        # The Mac flows (Data/IssueFlowsMac.json) have their findings in Private/Mac.
        { $_ -in 'macSetup', 'macApp', 'macScript', 'macAgentCheckIn', 'macMdmCheckIn', 'macCompliance', 'macUpdate', 'macAppUpdate' } { return Get-ITMacInstanceFinding -Instance $Instance -Context $Context -Presence $presence }
        'autopilotEsp' {
            if ($Instance.Outcome -ne 'Failed') { return }
            $times = Get-ITStepTime -Step $failing -Result $deciding
            return New-ITFinding -RuleId 'ESP-001' -Context $Context -Values @{ stepLabel = $failing.Label } -Instance $Instance -Step $failing -Confidence $failing.Confidence -Presence $presence -Evidence (Get-ITStepEvidence -Step $failing) -FirstSeenUtc $times[0] -LastSeenUtc $times[1]
        }
        'autopilotDevicePreparation' {
            if ($Instance.Outcome -eq 'Failed') {
                $times = Get-ITStepTime -Step $failing -Result $deciding
                return New-ITFinding -RuleId 'APDP-001' -Context $Context -Values @{ stepLabel = $failing.Label } -Instance $Instance -Step $failing -Confidence $failing.Confidence -Presence $presence -Evidence (Get-ITStepEvidence -Step $failing) -FirstSeenUtc $times[0] -LastSeenUtc $times[1]
            }
            $complete = (Find-ITItemById -List $deciding.Steps -Value 'complete')
            $desktop = (Find-ITItemById -List $deciding.Steps -Value 'desktop')
            if ($null -ne $complete -and $complete.State -eq 'completed' -and $null -ne $desktop -and $desktop.State -eq 'noEvidence') {
                $shell = $Context.Coverage['EventLog:Microsoft-Windows-Shell-Core/Operational']
                if ($null -ne $shell -and $shell.Present) {
                    return New-ITFinding -RuleId 'APDP-002' -Context $Context -Instance $Instance -Step $desktop -Confidence 'High confidence' -Presence ([pscustomobject]@{ State = 'cannotTell'; Why = 'The Shell-Core channel has no OobeExit after the page completed.' }) -Evidence (Get-ITStepEvidence -Step $complete) -LastSeenUtc $complete.LastUtc
                }
            }
        }
    }
}

function Get-ITRootCauseChain {
    <#
    .SYNOPSIS
        Root-cause chains between findings under the named time rules (ADR-0010): never above Possible.
    .DESCRIPTION
        whileRetryLoop: a Win32 app waiting (download or install not started) at collection while another app of the
        same package was in a retry loop on the single processing thread at that time.

        One chain per root cause, with all its effects (ADR-0010: one root cause with its effects): Steps hold the
        cause first, then the effects by their first time (then ID). LinkWords are the rule's words for the arrow
        (timeRules.<rule>.linkWords), which say that the link is possible only.
    .NOTES
        Regression: a cause with three effects (package E9) was three chains of two findings.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyCollection()][object[]] $Findings, [Parameter(Mandatory)] $Context)
    $rule = Get-ITPropertyValue $Context.Knowledge.TimeRules 'whileRetryLoop'
    $why = [string](Get-ITPropertyValue $rule 'why')
    $linkWords = [string](Get-ITPropertyValue $rule 'linkWords')
    $loops = @($Findings | Where-Object { $_.Rule -eq 'W32-002' -or ($_.Rule -eq 'W32-001' -and $_.Step -eq 'returnCode') })
    $waits = @($Findings | Where-Object { $_.Rule -in 'W32-004', 'W32-005' })
    $effectsByCause = [ordered]@{}
    foreach ($wait in $waits) {
        foreach ($loop in $loops) {
            if ($loop.InstanceKey -eq $wait.InstanceKey) { continue }
            if ($null -eq $loop.LastSeenUtc -or $null -eq $wait.FirstSeenUtc -or $null -eq $loop.FirstSeenUtc) { continue }
            # The wait lasts from its first record to collection when it is still present (nothing ended it), else to its
            # last record. It must overlap the loop.
            $waitEnd = $wait.LastSeenUtc
            if ($wait.State -eq 'stillPresent' -and $null -ne $Context.EvidenceEndUtc) { $waitEnd = $Context.EvidenceEndUtc }
            if ($null -eq $waitEnd -or $wait.FirstSeenUtc -gt $loop.LastSeenUtc -or $waitEnd -lt $loop.FirstSeenUtc) { continue }
            if (-not $effectsByCause.Contains($loop.Id)) { $effectsByCause[$loop.Id] = [System.Collections.Generic.List[object]]::new() }
            $effectsByCause[$loop.Id].Add($wait)
            break
        }
    }
    $number = 0
    foreach ($loop in $loops) {
        if (-not $effectsByCause.Contains($loop.Id)) { continue }
        $effects = $effectsByCause[$loop.Id].ToArray()
        if ($effects.Count -gt 1) {
            $keys = [string[]]@(foreach ($effect in $effects) { '{0:D20}|{1}' -f $effect.FirstSeenUtc.Ticks, $effect.Id })
            [Array]::Sort([Array]$keys, [Array]$effects, [System.Collections.IComparer][System.StringComparer]::Ordinal)
        }
        $number++
        $all = @(, $loop) + @($effects)
        $steps = @(for ($i = 0; $i -lt $all.Count; $i++) {
                [pscustomobject]@{
                    Step      = $i + 1
                    Role      = $(if ($i -eq 0) { 'Cause' } else { 'Effect' })
                    FindingId = $all[$i].Id
                    Title     = $all[$i].Title
                    Severity  = $all[$i].Severity
                    State     = $all[$i].State
                    TimeUtc   = $all[$i].FirstSeenUtc
                }
            })
        [pscustomobject]@{
            PSTypeName    = 'IntuneTroubleshooter.RootCauseChain'
            Id            = 'CH-{0}' -f $number
            Rule          = 'whileRetryLoop'
            Cause         = $loop.Id
            Effects       = [string[]]@(foreach ($effect in $effects) { $effect.Id })
            Steps         = $steps
            LinkWords     = $linkWords
            Confidence    = 'Possible'
            Link          = 'timeOnly'
            Why           = $why
            FurtherChecks = @((New-ITLikelyCause -Text 'Further checks' -Confidence 'Possible' -FurtherChecks 'network', 'deliveryOptimization', 'doctorDo' -Context $Context).FurtherChecks)
        }
    }
}

function Get-ITCrossAreaChain {
    <#
    .SYNOPSIS
        Chains from a cause found in the device facts to the findings it may explain (AnalysisRules.json, causeRules;
        owner decision 27 December 2026): never above Possible, because no record ties the two.
    .DESCRIPTION
        Runs after the fact findings joined the findings. A rule names its cause by the fact finding's category and ID,
        its effects by finding rule (optionally only at some steps) or by fact category, and its timing:
        - startsAfterCause: the effect began at or after the cause, so a failure that began before it is not linked.
        - presentAtCollection: the cause is one snapshot at collection, and the effect was still there (stillPresent or
          cannotTell).
        - nearCause: the effect's period (to the end of the evidence when it is still present) overlaps the cause's,
          widened by windowMinutes on both sides.
        A cause that is Informational or recovered makes no chain; nor does one without the times its timing needs. One
        chain per cause and rule, in the shape of Get-ITRootCauseChain, numbered after -StartNumber.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyCollection()][object[]] $Findings, [Parameter(Mandatory)] $Context, [int] $StartNumber = 0)
    $number = $StartNumber
    $end = $Context.EvidenceEndUtc
    $factId = { param($Finding) $ids = @(Get-ITPropertyList $Finding 'FactFindings'); if ($ids.Count) { [string]$ids[0] } else { [string]$Finding.Id } }
    foreach ($rule in @($Context.Knowledge.CauseRules)) {
        if ($null -eq $rule) { continue }
        $id = [string](Get-ITPropertyValue $rule 'id')
        $causeSpec = Get-ITPropertyValue $rule 'cause'
        $effectSpec = Get-ITPropertyValue $rule 'effects'
        $timing = [string](Get-ITPropertyValue $rule 'timing')
        if (-not $id -or $null -eq $causeSpec -or $null -eq $effectSpec -or $timing -notin 'startsAfterCause', 'presentAtCollection', 'nearCause') {
            $Context.Limits.Add("The cause rule '$(Format-ITFoundValue $id)' is not in a form this module version reads, so it made no chain.")
            continue
        }
        $category = [string](Get-ITPropertyValue $causeSpec 'category')
        $pattern = [string](Get-ITPropertyValue $causeSpec 'idPattern')
        $rules = [string[]]@(Get-ITPropertyList $effectSpec 'rules')
        $categories = [string[]]@(Get-ITPropertyList $effectSpec 'categories')
        $stepRules = @(Get-ITPropertyList $effectSpec 'stepRules')
        $window = [timespan]::FromMinutes([double][int](Get-ITPropertyValue $rule 'windowMinutes'))
        foreach ($cause in $Findings) {
            if ($null -eq $cause -or [string](Get-ITPropertyValue $cause 'Origin') -ne 'Facts' -or [string](Get-ITPropertyValue $cause 'Category') -cne $category) { continue }
            if ($pattern -and (& $factId $cause) -notmatch $pattern) { continue }
            if ([string]$cause.Severity -eq 'Informational' -or [string]$cause.State -in 'recovered', 'earlier') { continue }
            $causeFirst = $cause.FirstSeenUtc
            $causeLast = $(if ($cause.LastSeenUtc -is [datetime]) { $cause.LastSeenUtc } else { $causeFirst })
            if ($timing -ne 'presentAtCollection' -and $causeFirst -isnot [datetime]) { continue }
            $effects = [System.Collections.Generic.List[object]]::new()
            foreach ($effect in $Findings) {
                if ($null -eq $effect -or [object]::ReferenceEquals($effect, $cause)) { continue }
                $isEffect = $false
                $effectRule = [string](Get-ITPropertyValue $effect 'Rule')
                if ($effectRule -and $effectRule -in $rules) { $isEffect = $true }
                elseif ($effectRule) { foreach ($entry in $stepRules) { if ($effectRule -eq [string](Get-ITPropertyValue $entry 'rule') -and [string]$effect.Step -in @(Get-ITPropertyList $entry 'steps')) { $isEffect = $true } } }
                elseif ([string](Get-ITPropertyValue $effect 'Origin') -eq 'Facts' -and [string](Get-ITPropertyValue $effect 'Category') -in $categories) { $isEffect = $true }
                if (-not $isEffect -or [string]$effect.Severity -eq 'Informational') { continue }
                $first = $effect.FirstSeenUtc
                $last = $(if ([string]$effect.State -eq 'stillPresent' -and $end -is [datetime]) { $end } elseif ($effect.LastSeenUtc -is [datetime]) { $effect.LastSeenUtc } else { $first })
                $linked = $false
                switch ($timing) {
                    'startsAfterCause' { $linked = $first -is [datetime] -and $first -ge $causeFirst }
                    'presentAtCollection' { $linked = [string]$effect.State -in 'stillPresent', 'cannotTell' }
                    'nearCause' { $linked = $first -is [datetime] -and $last -is [datetime] -and $first -le ($causeLast + $window) -and $last -ge ($causeFirst - $window) }
                }
                if ($linked) { $effects.Add($effect) }
            }
            if ($effects.Count -eq 0) { continue }
            $list = $effects.ToArray()
            if ($list.Count -gt 1) {
                $keys = [string[]]@(foreach ($effect in $list) { '{0:D20}|{1}' -f $(if ($effect.FirstSeenUtc -is [datetime]) { $effect.FirstSeenUtc.Ticks } else { [long]0 }), $effect.Id })
                [Array]::Sort([Array]$keys, [Array]$list, [System.Collections.IComparer][System.StringComparer]::Ordinal)
            }
            $number++
            $all = @(, $cause) + @($list)
            $steps = @(for ($i = 0; $i -lt $all.Count; $i++) {
                    [pscustomobject]@{
                        Step      = $i + 1
                        Role      = $(if ($i -eq 0) { 'Cause' } else { 'Effect' })
                        FindingId = $all[$i].Id
                        Title     = $all[$i].Title
                        Severity  = $all[$i].Severity
                        State     = $all[$i].State
                        TimeUtc   = $all[$i].FirstSeenUtc
                    }
                })
            $checks = @()
            $names = [string[]]@(Get-ITPropertyList $rule 'furtherChecks')
            if ($names.Count) { $checks = @((New-ITLikelyCause -Text 'Further checks' -Confidence 'Possible' -FurtherChecks $names -Context $Context).FurtherChecks) }
            $reference = $null
            $referenceName = [string](Get-ITPropertyValue $rule 'reference')
            if ($referenceName) {
                $found = Get-ITPropertyValue $Context.Knowledge.References $referenceName
                if ($null -ne $found) { $reference = [pscustomobject]@{ Title = [string](Get-ITPropertyValue $found 'title'); Url = [string](Get-ITPropertyValue $found 'url') } }
            }
            [pscustomobject]@{
                PSTypeName    = 'IntuneTroubleshooter.RootCauseChain'
                Id            = 'CH-{0}' -f $number
                Rule          = $id
                Cause         = $cause.Id
                Effects       = [string[]]@(foreach ($effect in $list) { $effect.Id })
                Steps         = $steps
                LinkWords     = [string](Get-ITPropertyValue $rule 'linkWords')
                Confidence    = 'Possible'
                Link          = 'timeOnly'
                Why           = [string](Get-ITPropertyValue $rule 'why')
                FurtherChecks = $checks
                Reference     = $reference
            }
        }
    }
}

function Select-ITMainIssue {
    <#
    .SYNOPSIS
        Orders the findings that can be the main issue (selection in IssueFlows.json) and returns them, best first.
    .DESCRIPTION
        Candidates: findings above Informational; Autopilot findings only when the purpose includes Autopilot. Order:
        presence (stillPresent, cannotTell, earlier, recovered), then the selection's sort keys: severity, confidence, flow rank,
        placed, last seen (newest first), occurrences (most first), finding ID (ordinal).
    #>
    [CmdletBinding()]
    param([AllowEmptyCollection()][object[]] $Findings, [Parameter(Mandatory)] $Context, [bool] $Autopilot)
    $selection = $Context.Knowledge.Selection
    $presenceOrder = @(Get-ITPropertyList $selection 'presenceOrder')
    $orders = @{}
    foreach ($key in @(Get-ITPropertyList $selection 'sortKeys')) { $orders[[string](Get-ITPropertyValue $key 'key')] = @(Get-ITPropertyList $key 'order') }
    $candidates = @($Findings | Where-Object { $_.Severity -ne 'Informational' -and ($Autopilot -or $_.Flow -notin 'autopilotEsp', 'autopilotDevicePreparation') })
    if ($candidates.Count -eq 0) { return , @() }
    $rank = {
        param($list, $value)
        $index = [array]::IndexOf([object[]]$list, $value)
        if ($index -lt 0) { $index = $list.Count }
        $index
    }
    $keys = [string[]]@(foreach ($finding in $candidates) {
            $last = $(if ($null -ne $finding.LastSeenUtc) { [datetime]::MaxValue.Ticks - $finding.LastSeenUtc.Ticks } else { [datetime]::MaxValue.Ticks })
            '{0:D2}{1:D2}{2:D2}{3:D2}{4:D2}{5:D20}{6:D10}|{7}' -f (& $rank $presenceOrder $finding.State), (& $rank $orders['severity'] $finding.Severity), (& $rank $orders['confidence'] $finding.Confidence), (& $rank $orders['flowRank'] $finding.Flow), (& $rank $orders['placed'] $finding.Placed), $last, ([int]::MaxValue - [int]$finding.Occurrences), $finding.Id
        })
    $array = [object[]]$candidates
    [Array]::Sort([Array]$keys, [Array]$array, [System.Collections.IComparer][System.StringComparer]::Ordinal)
    , $array
}

function Get-ITFallbackOrder {
    <#
    .SYNOPSIS
        The findings above Informational, still present ones first, then the most severe: the order used when
        Select-ITMainIssue fails, so that a fault in choosing the main issue never reads as "no problems found". It needs
        nothing from the data files.
    #>
    [CmdletBinding()]
    param([AllowEmptyCollection()][object[]] $Findings)
    $states = 'stillPresent', 'cannotTell', 'earlier', 'recovered'
    $severities = 'Critical', 'High', 'Medium', 'Low'
    $place = { param($List, $Value) $at = [array]::IndexOf([object[]]$List, $Value); if ($at -lt 0) { $List.Count } else { $at } }
    @($Findings | Where-Object { $null -ne $_ -and $_.Severity -ne 'Informational' } | Sort-Object -Property @{ Expression = { & $place $states $_.State } }, @{ Expression = { & $place $severities $_.Severity } }, Id)
}

function New-ITIssueMap {
    <#
    .SYNOPSIS
        The issue map of a finding: its flow drawn from the instance's deciding attempt, every step with its state and
        evidence, the failing step, loops, and 'No evidence' where the logs do not cover.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Creates an in-memory object only.')]
    [CmdletBinding()]
    param($Finding, $Instance, [string] $Heading)
    if ($null -eq $Instance -or $null -eq $Instance.Deciding) { return $null }
    $result = $Instance.Deciding
    [pscustomobject]@{
        PSTypeName   = 'IntuneTroubleshooter.IssueMap'
        Heading      = $Heading
        FindingId    = $(if ($null -ne $Finding) { $Finding.Id })
        Flow         = $Instance.Flow.Id
        FlowTitle    = $Instance.Flow.Title
        Drawable     = $Instance.Flow.Drawable
        Variant      = $(if ($null -ne $Instance.Variant) { $Instance.Variant.Id })
        Subject      = $Instance.Label
        InstanceKey  = $Instance.Key
        Outcome      = $Instance.Outcome
        Presence     = $Instance.Presence
        PresenceLabel = $Instance.PresenceLabel
        Attempt      = $result.Index
        Attempts     = $Instance.Attempts.Count
        FailingStep  = $(if ($null -ne $result.FailingStep) { $result.FailingStep.Id })
        CurrentStep  = $(if ($null -ne $Instance.Extra['CurrentStep']) { $Instance.Extra['CurrentStep'].Id })
        Loops        = @($Instance.Loops)
        Steps        = @(ConvertTo-ITStepView -Steps $result.Steps)
    }
}

function ConvertTo-ITStepView {
    <#
    .SYNOPSIS
        Steps as they go into the result: without the internal hit lists.
    #>
    [CmdletBinding()]
    param([object[]] $Steps)
    foreach ($step in $Steps) {
        [pscustomobject]@{
            PSTypeName = 'IntuneTroubleshooter.FlowStep'
            Id         = $step.Id
            Label      = $step.Label
            Zone       = $step.Zone
            DrawZone   = $step.DrawZone
            Component  = $step.Component
            Optional   = $step.Optional
            State      = $step.State
            Basis      = $step.Basis
            Confidence = $step.Confidence
            Code       = $step.Code
            Loop       = $step.Loop
            Note       = $step.Note
            ConflictingEvidence = $step.ConflictingEvidence
            ImpliedBy  = $(if ($null -ne $step.ImpliedBy) { [pscustomobject]@{ Step = $step.ImpliedBy.Step; Label = $step.ImpliedBy.Label; Evidence = (Get-ITFirstEvidence -Step $step.ImpliedBy.From) } })
            Records    = $step.Records
            FirstUtc   = $step.FirstUtc
            LastUtc    = $step.LastUtc
            Evidence   = (Get-ITStepEvidence -Step $step)
            Unproven   = (Get-ITStepUnproven -Step $step)
        }
    }
}
