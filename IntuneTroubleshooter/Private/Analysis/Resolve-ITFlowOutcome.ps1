function Get-ITCodeInfo {
    <#
    .SYNOPSIS
        What a code means, from AnalysisRules.json 'codes': the code as found, as hexadecimal, its name, meaning,
        its short meaning, what to do about it, whether it is a success code, and its reference. Decimal HRESULTs (-2147023278) are shown in hexadecimal, and
        0x8007xxxx codes are also looked up as the Win32 code they carry. Unknown codes return the code only.

        Name is empty for a code whose Microsoft page gives it a meaning and no name: the name is never made up.
        Detail is what Microsoft adds for Intune or Autopilot ('detail' in the data): it goes with the likely cause.
        SeeAlso holds the keys of further references ('seeAlso' in the data), for a meaning taken from more than one page.

        A meaning the data limits to some flows is given only for -Flow being one of them: 429 is an HTTP status in a
        check-in, and could be any installer's exit code elsewhere.
    #>
    [CmdletBinding()]
    param([AllowNull()][string] $Code, [Parameter(Mandatory)] $Knowledge, [AllowNull()][string] $Flow)
    if (-not $Code) { return $null }
    $text = $Code.Trim()
    $hex = $null
    $number = [long]0
    # TryParse, not [Convert]::ToInt64: hexadecimal digits that hold more than 64 bits are no number, and the code is
    # then returned as found, without a meaning (the last branch), instead of an error that ends the analysis.
    if ($text -match '^0x([0-9A-Fa-f]+)$' -and [long]::TryParse($Matches[1], [Globalization.NumberStyles]::AllowHexSpecifier, [Globalization.CultureInfo]::InvariantCulture, [ref] $number)) { $hex = '0x' + $Matches[1].ToLowerInvariant().TrimStart('0'); if ($hex -eq '0x') { $hex = '0x0' } }
    elseif ([long]::TryParse($text, [Globalization.NumberStyles]::Integer, [Globalization.CultureInfo]::InvariantCulture, [ref] $number)) {
        if ($number -lt 0) { $number = $number -band 0xFFFFFFFFL }
        if ($number -gt 0xFFFF) { $hex = '0x{0:x8}' -f $number }
    }
    # An error of Microsoft Entra ID, 'AADSTS' and its number, is looked up as it is written.
    elseif ($text -notmatch '^AADSTS\d{4,8}$') { return [pscustomobject]@{ Code = $text; Hex = $null; Name = $null; Meaning = $null; Short = $null; Action = $null; Success = $null; Reference = $null; SeeAlso = [string[]]@(); Detail = $null } }
    $entry = $null
    $codes = $Knowledge.Codes
    foreach ($candidate in @($text.ToLowerInvariant(), $hex, [string]$number)) {
        if (-not $candidate) { continue }
        $found = Get-ITPropertyValue $codes $candidate
        if ($null -eq $found) { continue }
        $only = @(Get-ITPropertyList $found 'flows')
        if ($only.Count -gt 0 -and $only -notcontains $Flow) { continue }
        $entry = $found
        break
    }
    if ($null -eq $entry -and ($number -band 0xFFFF0000L) -eq 0x80070000L) {
        $entry = Get-ITPropertyValue $codes ([string]($number -band 0xFFFF))
        if ($null -ne $entry -and @(Get-ITPropertyList $entry 'flows').Count -gt 0) { $entry = $null }
    }
    [pscustomobject]@{
        Code      = $text
        Hex       = $hex
        Name      = $(if ($entry) { [string](Get-ITPropertyValue $entry 'name') })
        Meaning   = $(if ($entry) { [string](Get-ITPropertyValue $entry 'meaning') })
        Short     = $(if ($entry) { [string](Get-ITPropertyValue $entry 'short') })
        Action    = $(if ($entry) { [string](Get-ITPropertyValue $entry 'action') })
        Success   = $(if ($entry) { [bool](Get-ITPropertyValue $entry 'success') })
        Reference = $(if ($entry) { [string](Get-ITPropertyValue $entry 'reference') })
        Detail    = $(if ($entry) { [string](Get-ITPropertyValue $entry 'detail') })
        SeeAlso   = [string[]]@(if ($entry) { foreach ($name in @(Get-ITPropertyList $entry 'seeAlso')) { if ($name) { [string]$name } } })
    }
}

function Format-ITCodeText {
    <#
    .SYNOPSIS
        ' with code 1618 (ERROR_INSTALL_ALREADY_RUNNING: Another installation is already in progress.)', or '' without a
        code. A code with a meaning and no name gives ' with code 0x8018002b (the meaning)'.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()][string] $Code, [Parameter(Mandatory)] $Knowledge, [AllowNull()][string] $Flow)
    $info = Get-ITCodeInfo -Code $Code -Knowledge $Knowledge -Flow $Flow
    if ($null -eq $info) { return '' }
    $shown = $info.Code
    if ($info.Hex -and $info.Hex -ne $info.Code.ToLowerInvariant()) { $shown = "$($info.Code) ($($info.Hex))" }
    if ($info.Name) { return " with code $shown ($($info.Name): $($info.Meaning))" }
    if ($info.Meaning) { return " with code $shown ($($info.Meaning))" }
    " with code $shown"
}

function Get-ITFailurePatternSet {
    <#
    .SYNOPSIS
        The patterns that set a failed or repeating state somewhere in a flow (to choose which attempts to evaluate
        when an instance has many).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Flow)
    $set = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::Ordinal)
    foreach ($step in $Flow.Steps) { foreach ($rule in $step.Rules) { if ($rule.State -in 'failed', 'repeating') { $null = $set.Add($rule.PatternId) } } }
    , $set
}

function Get-ITDecidingAttempt {
    <#
    .SYNOPSIS
        The attempt that decides an instance's outcome: the latest, except where the latest may not have ended.
    .DESCRIPTION
        mdmSync and imeCheckIn: the latest session or request that ended (sessions and requests still open at
        collection do not decide); a check-in that stopped because the agent got no token ended too. enrollment: the latest that is an enrollment (Get-ITEnrollmentKind). win32App: the
        latest with download or install records, so that a re-evaluation that only detects the app does not hide the
        install that put it there. When none qualifies, the latest attempt.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Flow, [Parameter(Mandatory)][object[]] $Attempts)
    $endPatterns = $null
    switch ($Flow.Id) {
        'mdmSync' { $endPatterns = @('sync.end') }
        'imeCheckIn' { $endPatterns = @('ime.req.ok', 'ime.req.webex', 'ime.req.noproxy') }
        'win32App' { $endPatterns = @('w32.dl.invoked', 'w32.dl.start', 'w32.dl.progress', 'w32.dl.state', 'w32.dl.pendingMI', 'w32.contentinfo', 'w32.exec.invoked', 'w32.exhausted', 'w32.exec.state', 'w32.winget.exec', 'reg.w32.enforcement') }
        # The Mac flows (Data/IssueFlowsMac.json): the latest attempt with the records Get-ITMacDecidingPattern names.
        'macMdmCheckIn' { $chosen = Get-ITMacMdmDecidingAttempt -Attempts $Attempts; if ($null -ne $chosen) { return $chosen } }
        'macAgentCheckIn' { $chosen = Get-ITMacAgentDecidingAttempt -Attempts $Attempts; if ($null -ne $chosen) { return $chosen } }
        { $_ -in 'macApp', 'macScript', 'macAgentCheckIn', 'macUpdate', 'macAppUpdate' } { $endPatterns = @(Get-ITMacDecidingPattern -FlowId $Flow.Id) }
    }
    for ($i = $Attempts.Count - 1; $i -ge 0; $i--) {
        $attempt = $Attempts[$i]
        if ($Flow.Id -eq 'enrollment') {
            if (-not $attempt.PSObject.Properties['Renewal'] -or -not $attempt.Renewal) { return $attempt }
            continue
        }
        if ($null -eq $endPatterns) { return $attempt }
        if ($Flow.Id -eq 'imeCheckIn' -and (Test-ITTokenFailedLast -Items $attempt.Items)) { return $attempt }
        foreach ($item in $attempt.Items) {
            if ($endPatterns -contains $item.M.PatternId) {
                if ($item.M.PatternId -eq 'w32.winget.exec' -and $item.M.Captures['executor'] -ne 'Execution') { continue }
                return $attempt
            }
        }
    }
    $Attempts[$Attempts.Count - 1]
}

function Complete-ITFlowInstance {
    <#
    .SYNOPSIS
        Evaluates an instance's attempts, picks the deciding attempt, and sets the outcome, current and failing step,
        loops across attempts, and whether the instance is placed.
    .DESCRIPTION
        Instances with more attempts than limits.attemptsPerInstance are evaluated on the latest attempt, the deciding
        attempt (Get-ITDecidingAttempt) and the attempts that hold a record of a failing pattern (the newest of them up
        to the limit); the others are counted in Extra.AttemptsNotEvaluated.

        An outer loop is two or more evaluated attempts that failed at the same step with the same code (docs/ISSUE-
        FLOWS.md, loops); several groups can exist.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Changes an in-memory object only.')]
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Instance, [Parameter(Mandatory)] $Context)
    $flow = $Instance.Flow
    $limit = [int](Get-ITPropertyValue $Context.Knowledge.Limits 'attemptsPerInstance')
    if ($limit -le 0) { $limit = 50 }
    $attempts = $Instance.Attempts.ToArray()
    if ($attempts.Count -eq 0) { $Instance.Results = @(); return }
    $decidingAttempt = Get-ITDecidingAttempt -Flow $flow -Attempts $attempts
    $selected = $attempts
    if ($attempts.Count -gt $limit) {
        # The latest attempt and the deciding one are always evaluated; then the newest attempts with a failing record.
        $failing = $Context.FailurePatterns[$flow.Id]
        if ($null -eq $failing) { $failing = Get-ITFailurePatternSet -Flow $flow; $Context.FailurePatterns[$flow.Id] = $failing }
        $keep = [bool[]]::new($attempts.Count)
        $keep[$attempts.Count - 1] = $true
        $kept = 1
        for ($i = 0; $i -lt $attempts.Count; $i++) { if ($attempts[$i].Index -eq $decidingAttempt.Index -and -not $keep[$i]) { $keep[$i] = $true; $kept++ } }
        for ($i = $attempts.Count - 2; $i -ge 0 -and $kept -lt $limit; $i--) {
            if ($keep[$i]) { continue }
            foreach ($item in $attempts[$i].Items) { if ($failing.Contains($item.M.PatternId)) { $keep[$i] = $true; $kept++; break } }
        }
        $selected = @(for ($i = 0; $i -lt $attempts.Count; $i++) { if ($keep[$i]) { $attempts[$i] } })
        $Instance.Extra['AttemptsNotEvaluated'] = $attempts.Count - $selected.Count
    }
    $results = [System.Collections.Generic.List[object]]::new()
    $latestIndex = $attempts[$attempts.Count - 1].Index
    $deciding = $null
    foreach ($attempt in $selected) {
        $result = Measure-ITFlowAttempt -Instance $Instance -Attempt $attempt -Context $Context -Latest:($attempt.Index -eq $latestIndex)
        $results.Add($result)
        if ($attempt.Index -eq $decidingAttempt.Index) { $deciding = $result }
    }
    $Instance.Results = $results.ToArray()
    if ($results.Count -eq 0) { return }
    if ($null -eq $deciding) { $deciding = $results[$results.Count - 1] }
    $Instance.Deciding = $deciding
    $definition = $Context.Knowledge.Outcomes[$flow.Id]
    $Instance.Outcome = Get-ITAttemptOutcome -Result $deciding -Definition $definition -Latest:($deciding.Index -eq $latestIndex)
    # A delivery known only from 'no longer installed' (1903): removed, not an attempt without an outcome.
    if ($Instance.Outcome -eq 'NoOutcome' -and $null -ne $Instance.Extra['RemovedUtc'] -and $deciding.Records -eq 0) { $Instance.Outcome = 'Removed' }

    # Current step and placement.
    $steps = $deciding.Steps
    $current = $null
    switch ($Instance.Outcome) {
        'Failed' { $current = $deciding.FailingStep }
        'NotApplicable' { $current = (Find-ITItemById -List $steps -Value $deciding.EndedBy.Step) }
        default {
            if ($null -ne $deciding.EndedBy) { $current = (Find-ITItemById -List $steps -Value $deciding.EndedBy.Step) }
            else {
                foreach ($step in $steps) { if ($step.State -in 'inProgress', 'repeating') { $current = $step } }
                if ($null -eq $current) { foreach ($step in $steps) { if ($step.Basis -in 'direct', 'startedAndFollowed' -and $step.State -notin 'noEvidence', 'skipped') { $current = $step } } }
            }
        }
    }
    $Instance.Extra['CurrentStep'] = $current
    $placed = $false
    if ($null -ne $current) {
        $placed = $true
        foreach ($step in $steps) {
            if ($step.Id -eq $current.Id) { break }
            if ($step.Optional) { continue }
            # A step that ran again and again (an installer retried on 1618) has its own records: it is placed.
            if ($step.State -notin 'completed', 'completedImplied', 'completedAfterRetry', 'skipped', 'repeating') { $placed = $false }
        }
    }
    $Instance.Extra['Placed'] = $placed

    # Outer loops: attempts that failed at the same step with the same code.
    $groups = [ordered]@{}
    foreach ($result in $results) {
        $failingStep = $result.FailingStep
        if ($null -eq $failingStep -or $failingStep.State -ne 'failed') { continue }
        $key = "$($failingStep.Id)|$($failingStep.Code)"
        $list = $groups[$key]
        if ($null -eq $list) { $list = [System.Collections.Generic.List[object]]::new(); $groups[$key] = $list }
        $list.Add($result)
    }
    $minimum = [Math]::Max(2, $Context.Knowledge.LoopMinimum)
    $loops = @(foreach ($key in $groups.Keys) {
            $list = $groups[$key]
            if ($list.Count -lt $minimum) { continue }
            [pscustomobject]@{
                PSTypeName = 'IntuneTroubleshooter.FlowLoop'
                Kind       = 'outer'
                Step       = $list[0].FailingStep.Id
                StepLabel  = $list[0].FailingStep.Label
                Code       = $list[0].FailingStep.Code
                Count      = $list.Count
                FirstUtc   = $list[0].StartUtc
                LastUtc    = $list[$list.Count - 1].EndUtc
                Expected   = [string](Get-ITPropertyValue $Context.Knowledge.ExpectedCadence $flow.Id)
            }
        })
    # Inner loops of the deciding attempt. One retry loop can show on two steps (an installer run again on 1618 repeats
    # 'Install' and 'Return code'): a loop is left out when a later step has a loop of the same count over an
    # overlapping time, which is the same loop seen where its code is.
    $inner = @(foreach ($step in $deciding.Steps) { if ($null -ne $step.Loop) { $step } })
    for ($i = 0; $i -lt $inner.Count; $i++) {
        $step = $inner[$i]
        $same = $false
        for ($j = $i + 1; $j -lt $inner.Count; $j++) {
            $other = $inner[$j].Loop
            if ($other.Count -ne $step.Loop.Count) { continue }
            if ($null -eq $step.Loop.FirstUtc -or $null -eq $other.FirstUtc -or ($step.Loop.FirstUtc -le $other.LastUtc -and $other.FirstUtc -le $step.Loop.LastUtc)) { $same = $true; break }
        }
        if ($same) { continue }
        $loops += [pscustomobject]@{ PSTypeName = 'IntuneTroubleshooter.FlowLoop'; Kind = 'inner'; Step = $step.Id; StepLabel = $step.Label; Code = $step.Code; Count = $step.Loop.Count; FirstUtc = $step.Loop.FirstUtc; LastUtc = $step.Loop.LastUtc; Expected = $null }
    }
    $Instance.Loops = $loops
}

function Get-ITAttemptOutcome {
    <#
    .SYNOPSIS
        The outcome of an evaluated attempt: NotApplicable, AlreadyPresent (or the flow's name for a flow ended as
        completed), Failed, the flow's completed name, InProgress, or NoOutcome.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] $Result, $Definition, [switch] $Latest)
    if ($null -ne $Result.EndedBy) {
        if ($Result.EndedBy.As -eq 'notApplicable') { return 'NotApplicable' }
        $endedStep = (Find-ITItemById -List $Result.Steps -Value $Result.EndedBy.Step)
        $isOutcomeStep = $null -ne $Definition -and $Definition.Steps -contains $Result.EndedBy.Step
        if (-not $isOutcomeStep -and $null -ne $endedStep) { return $(if ($null -ne $Definition -and $Definition.EndedCompleted) { $Definition.EndedCompleted } else { 'Completed' }) }
    }
    if ($null -ne $Result.FailingStep -and $Result.FailingStep.State -eq 'failed') { return 'Failed' }
    if ($null -ne $Definition) {
        foreach ($step in $Result.Steps) {
            if ($Definition.Steps -contains $step.Id -and $step.State -in 'completed', 'completedAfterRetry' -and $step.Basis -in 'direct', 'startedAndFollowed') { return $Definition.Completed }
        }
    }
    foreach ($step in $Result.Steps) { if ($step.State -in 'inProgress', 'repeating') { return $(if ($Latest) { 'InProgress' } else { 'Interrupted' }) } }
    'NoOutcome'
}

function Get-ITInstancePresence {
    <#
    .SYNOPSIS
        Whether an instance's problem is still present at collection (stillPresent, cannotTell, earlier, recovered), with
        the reason, following each flow's 'presence' definition. Windows Update also has a Label: the state in the words
        of what the package proves, from Set-ITUpdateStanding.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Instance, [Parameter(Mandatory)] $Context)
    $standing = $Instance.Extra['Standing']
    if ($null -ne $standing) { return $standing }
    $results = $Instance.Results
    if ($null -eq $results -or $results.Count -eq 0) { return [pscustomobject]@{ State = 'cannotTell'; Why = 'No attempt could be evaluated.' } }
    $deciding = $Instance.Deciding
    $after = @(foreach ($result in $results) { if ($result.Index -gt $deciding.Index) { $result } })
    $definition = $Context.Knowledge.Outcomes[$Instance.Flow.Id]
    $laterSuccess = $null
    foreach ($result in $after) {
        $outcome = Get-ITAttemptOutcome -Result $result -Definition $definition
        if ($outcome -notin 'Failed', 'InProgress', 'Interrupted', 'NoOutcome', 'NotApplicable') { $laterSuccess = $result }
    }
    $failedEarlier = @(foreach ($result in $results) { if ($result.Index -lt $deciding.Index -and $null -ne $result.FailingStep -and $result.FailingStep.State -eq 'failed') { $result } })
    if ($Instance.Outcome -notin 'Failed', 'InProgress') {
        # An update started again after its last failure, without an end in the evidence, has not recovered (regression:
        # it was called recovered because its latest attempt had not failed).
        if ($Instance.Flow.Id -eq 'windowsUpdate' -and $Instance.Outcome -in 'NoOutcome', 'Interrupted' -and $failedEarlier.Count -gt 0) {
            $mended = $false
            foreach ($result in $results) { if ($result.Index -gt $failedEarlier[-1].Index -and $result.Index -lt $deciding.Index -and (Get-ITAttemptOutcome -Result $result -Definition $definition) -notin 'Failed', 'InProgress', 'Interrupted', 'NoOutcome', 'NotApplicable') { $mended = $true } }
            if (-not $mended) { return [pscustomobject]@{ State = 'cannotTell'; Why = 'It failed before, and the end of the latest attempt is not in the evidence.' } }
        }
        if ($failedEarlier.Count -gt 0) { return [pscustomobject]@{ State = 'recovered'; Why = "An earlier attempt failed at '$($failedEarlier[-1].FailingStep.Label)'; the latest ended $($Instance.Outcome)." } }
        if ($Instance.Outcome -eq 'Removed') { return [pscustomobject]@{ State = 'cannotTell'; Why = 'The product was reported no longer installed (1903) and no later delivery follows.' } }
        if ($Instance.Outcome -in 'NoOutcome', 'Interrupted') { return [pscustomobject]@{ State = 'cannotTell'; Why = 'No attempt reached an outcome in the evidence.' } }
        # Nothing failed: there is no issue whose presence could be judged.
        return [pscustomobject]@{ State = 'none'; Why = "No attempt failed; the latest ended $($Instance.Outcome)." }
    }
    if ($null -ne $laterSuccess) { return [pscustomobject]@{ State = 'recovered'; Why = 'A later attempt succeeded.' } }
    switch ($Instance.Flow.Id) {
        'win32App' {
            $failedState = $null
            $successState = $null
            foreach ($record in @($Instance.Extra['Registry'])) {
                if ($null -eq $record -or $null -eq $record.Enforcement) { continue }
                $state = [string]$record.Enforcement.Captures['enforcementState']
                $known = Get-ITPropertyValue $Context.Knowledge.EnforcementStates $state
                $meaning = [string](Get-ITPropertyValue $known 'outcome')
                if ($meaning -eq 'Failed') { $failedState = $state }
                elseif ($meaning -eq 'Installed') { $successState = $state }
            }
            if ($Instance.Outcome -eq 'InProgress') { return [pscustomobject]@{ State = 'stillPresent'; Why = 'The latest attempt had not ended when the logs were collected.' } }
            if ($failedState) { return [pscustomobject]@{ State = 'stillPresent'; Why = "The IME registry still holds the failed state $failedState for the app." } }
            if ($successState) { return [pscustomobject]@{ State = 'recovered'; Why = "The IME registry holds the state $successState (installed) for the app." } }
            return [pscustomobject]@{ State = 'cannotTell'; Why = 'The app has no state in the IME registry to compare with the log.' }
        }
        'lobApp' {
            if ($Instance.Extra['Duplicates']) {
                return [pscustomobject]@{ State = 'cannotTell'; Why = "The same product code also arrived as $(@($Instance.Extra['Duplicates']) -join ', '); the other delivery's outcome decides whether the product is installed." }
            }
            return [pscustomobject]@{ State = 'stillPresent'; Why = 'No later successful install (1922) of the product code follows the failure.' }
        }
        'platformScript' {
            $registry = $Instance.Extra['Registry']
            if ($null -ne $registry -and $registry.Captures['result'] -eq 'Failed') { return [pscustomobject]@{ State = 'stillPresent'; Why = 'The IME registry holds the result Failed for the script.' } }
            if ($null -ne $Instance.Extra['MaxRun']) { return [pscustomobject]@{ State = 'stillPresent'; Why = 'The agent reported that the script has used up its retries.' } }
            if ($null -ne $registry -and $registry.Captures['result'] -eq 'Success') { return [pscustomobject]@{ State = 'recovered'; Why = 'The IME registry holds the result Success for the script.' } }
            return [pscustomobject]@{ State = 'cannotTell'; Why = 'The failure is only in the log, and the registry has no result for the script and user.' }
        }
        'cspPolicy' {
            $times = @(foreach ($result in $results) { if ($null -ne $result.FailingStep -and $result.FailingStep.State -eq 'failed' -and $null -ne $result.EndUtc) { $result.EndUtc } })
            $end = $Context.EvidenceEndUtc
            if ($times.Count -lt 2 -or $null -eq $end) { return [pscustomobject]@{ State = 'cannotTell'; Why = 'One failure and no later event for the setting: most settings are applied once and not logged again.' } }
            $gaps = @(for ($i = 1; $i -lt $times.Count; $i++) { ($times[$i] - $times[$i - 1]).TotalMinutes })
            $sorted = [double[]]$gaps
            [Array]::Sort($sorted)
            $median = $sorted[[int][Math]::Floor($sorted.Count / 2)]
            if (($end - $times[-1]).TotalMinutes -le $median * 1.5) { return [pscustomobject]@{ State = 'stillPresent'; Why = "The setting failed again about every $([int]$median) minutes, and the last failure is within that period of the end of the evidence." } }
            return [pscustomobject]@{ State = 'cannotTell'; Why = "The setting failed about every $([int]$median) minutes, but not in the last period before the end of the evidence." }
        }
        { $_ -in 'mdmSync', 'imeCheckIn' } {
            return [pscustomobject]@{ State = 'stillPresent'; Why = 'The latest attempt failed and none succeeded after it.' }
        }
        'remediation' {
            $source = $Context.Coverage['IME:HealthScripts']
            if ($null -ne $source -and $null -ne $source.LastUtc -and $null -ne $deciding.EndUtc -and ($source.LastUtc - $deciding.EndUtc).TotalDays -gt 2) {
                return [pscustomobject]@{ State = 'cannotTell'; Why = 'The latest run is more than two days before the end of the HealthScripts log.' }
            }
            return [pscustomobject]@{ State = 'stillPresent'; Why = 'The latest run of the remediation ended failed.' }
        }
        { $_ -in 'macSetup', 'macApp', 'macScript', 'macAgentCheckIn', 'macMdmCheckIn', 'macCompliance' } { return Get-ITMacInstancePresence -Instance $Instance -Context $Context }
        'enrollment' {
            if ($null -ne $deciding.EndUtc -and $null -ne $Context.EvidenceEndUtc -and ($Context.EvidenceEndUtc - $deciding.EndUtc).TotalDays -gt 3) { return [pscustomobject]@{ State = 'cannotTell'; Why = 'The failure is more than three days before the end of the evidence.' } }
            return [pscustomobject]@{ State = 'stillPresent'; Why = 'No successful enrollment followed the failure.' }
        }
        default {
            return [pscustomobject]@{ State = 'stillPresent'; Why = 'The latest record for it is a failure.' }
        }
    }
}
