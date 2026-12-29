function New-ITFlowInstance {
    <#
    .SYNOPSIS
        One thing a flow follows (an app, a script, a setting, a sync channel), with its attempts.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Creates an in-memory object only.')]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] $Flow,
        [Parameter(Mandatory)][string] $Key,
        [hashtable] $KeyParts = @{},
        [string] $Label
    )
    [pscustomobject]@{
        Flow      = $Flow
        Key       = $Key
        KeyParts  = $KeyParts
        Label     = $(if ($Label) { $Label } else { $Key })
        Variant   = $null
        Attempts  = ([System.Collections.Generic.List[object]]::new())
        Extra     = @{}
        Results   = $null
        Deciding  = $null
        Outcome   = $null
        Presence  = $null
        PresenceWhy = $null
        PresenceLabel = $null
        Loops     = @()
        Unrecognised = ([System.Collections.Generic.List[object]]::new())
    }
}

function Find-ITItemById {
    <#
    .SYNOPSIS
        The first item of a list whose property (Id by default) equals the value, or nothing. Safe under strict mode
        when the list is empty or the item is missing (@(...)[0] is not).
    #>
    param($List, $Value, [string] $Property = 'Id')
    if ($null -eq $List) { return $null }
    foreach ($entry in $List) {
        if ($null -ne $entry -and $entry.$Property -eq $Value) { return $entry }
    }
    $null
}

function Get-ITStableOrder {
    <#
    .SYNOPSIS
        The items ordered by their keys; items with equal keys keep the order they came in. Array.Sort alone does not
        keep it, and the .NET of Windows PowerShell 5.1 and of PowerShell 7 order equal keys differently, so the two
        editions could take a different record as the latest (two patterns on one record, values of one registry key).
        A plain function: it is called for every attempt.
    #>
    param([decimal[]] $Key, [object[]] $Item)
    $count = $Item.Count
    if ($count -lt 2) { return , $Item }
    $index = [int[]]::new($count)
    for ($i = 0; $i -lt $count; $i++) { $index[$i] = $i }
    $sorted = [decimal[]]$Key.Clone()
    [Array]::Sort([Array]$sorted, [Array]$index)
    $start = 0
    while ($start -lt $count) {
        $end = $start
        while ($end + 1 -lt $count -and $sorted[$end + 1] -eq $sorted[$start]) { $end++ }
        if ($end -gt $start) { [Array]::Sort($index, $start, $end - $start + 1) }
        $start = $end + 1
    }
    $result = [object[]]::new($count)
    for ($i = 0; $i -lt $count; $i++) { $result[$i] = $Item[$index[$i]] }
    , $result
}

function New-ITFlowAttempt {
    <#
    .SYNOPSIS
        Opens a new attempt on an instance and returns it.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Changes an in-memory object only.')]
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Instance, $OpenedBy)
    $attempt = [pscustomobject]@{
        Index    = $Instance.Attempts.Count + 1
        Items    = ([System.Collections.Generic.List[object]]::new())
        OpenedBy = $OpenedBy
        Closed   = $false
    }
    $Instance.Attempts.Add($attempt)
    $attempt
}

function Add-ITAttemptItem {
    <#
    .SYNOPSIS
        Ties a match to an attempt, with how it was linked (sharedId, threadSequence, eventSequence or timeOnly).
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Changes an in-memory object only.')]
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Attempt, [Parameter(Mandatory)] $Match, [string] $Link = 'sharedId')
    $Attempt.Items.Add([pscustomobject]@{ M = $Match; Link = $Link })
}

function Get-ITLinkConfidence {
    <#
    .SYNOPSIS
        The confidence a link method allows (ADR-0010): shared ID Confirmed, thread or event sequence High confidence,
        time only Possible.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()][string] $Link)
    switch ($Link) {
        'sharedId' { 'Confirmed' }
        'threadSequence' { 'High confidence' }
        'eventSequence' { 'High confidence' }
        'timeOnly' { 'Possible' }
        default { 'High confidence' }
    }
}

function Get-ITLowerConfidence {
    <#
    .SYNOPSIS
        One confidence level lower (for conflicting evidence).
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([string] $Confidence)
    switch ($Confidence) {
        'Confirmed' { 'High confidence' }
        'High confidence' { 'Possible' }
        default { 'Insufficient evidence' }
    }
}

function New-ITAnalysisEvidence {
    <#
    .SYNOPSIS
        Evidence for a step or finding from a match: where the record is, its time, the pattern, how it is linked.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Creates an in-memory object only.')]
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Match, [string] $Link, [string] $Note)
    $record = $Match.Record
    if ($Match.Pattern.Kind -eq 'registry') {
        return [pscustomobject]@{
            PSTypeName    = 'IntuneTroubleshooter.AnalysisEvidence'
            Source        = $Match.Source
            SourceFile    = $null
            Record        = "$($record.Path)\$($record.ValueName)"
            EventId       = $null
            TimeUtc       = $null
            LocalTime     = $null
            TimeBasis     = 'Snapshot'
            Pattern       = $Match.PatternId
            PatternStatus = $Match.Pattern.Status
            Link          = $Link
            Confidence    = (Get-ITLinkConfidence -Link $Link)
            Excerpt       = "$($record.ValueName) = $(Format-ITFoundValue $record.Text 300)"
            Note          = $Note
        }
    }
    $base = New-ITEvidence -InputObject $record -MaxExcerpt 400
    [pscustomobject]@{
        PSTypeName    = 'IntuneTroubleshooter.AnalysisEvidence'
        Source        = $Match.Source
        SourceFile    = $base.SourceFile
        Record        = $base.Record
        EventId       = $base.EventId
        TimeUtc       = $Match.TimeUtc
        LocalTime     = $Match.LocalTime
        TimeBasis     = $Match.TimeBasis
        Pattern       = $Match.PatternId
        PatternStatus = $Match.Pattern.Status
        Link          = $Link
        Confidence    = (Get-ITLinkConfidence -Link $Link)
        Excerpt       = $base.Excerpt
        Note          = $Note
    }
}

function Test-ITCondition {
    <#
    .SYNOPSIS
        Whether a match meets one 'when' condition of a rule, with key tokens (<appId>) replaced by the instance's
        values. Measure-ITFlowAttempt has the same test written out in its rule loop (it runs for every record of every
        attempt): a change here is made there too.
    #>
    # A plain function (no CmdletBinding): called for records that no rule took.
    param($Condition, $Match, $Instance)
    $value = $Match.Captures[$Condition.Name]
    if ($null -eq $value) { return $false }
    $regex = $Condition.Regex
    foreach ($token in $Condition.Tokens) {
        $part = $Instance.KeyParts[$token]
        if ($null -eq $part) { return $false }
        $regex = $regex.Replace("<$token>", [regex]::Escape([string]$part))
    }
    [string]$value -match $regex
}

function Test-ITRuleCheck {
    <#
    .SYNOPSIS
        The named checks behind the flows' 'position' and 'requires' texts (AnalysisRules.json maps text to check).
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)][string] $Check,
        [Parameter(Mandatory)] $Item,
        [Parameter(Mandatory)] $Attempt,
        [Parameter(Mandatory)] $Context,
        [hashtable] $StepStates = @{}
    )
    $key = $Item.M.SortKey
    switch ($Check) {
        'beforeExecInvoked' {
            foreach ($other in $Attempt.Items) { if ($other.M.PatternId -eq 'w32.exec.invoked' -and $other.M.SortKey -lt $key) { return $false } }
            return $true
        }
        'afterExpect' {
            foreach ($other in $Attempt.Items) { if ($other.M.PatternId -eq 'w32.expect' -and $other.M.SortKey -lt $key) { return $true } }
            return $false
        }
        'afterExpectInstallCompleted' {
            $after = $false
            foreach ($other in $Attempt.Items) { if ($other.M.PatternId -eq 'w32.expect' -and $other.M.SortKey -lt $key) { $after = $true } }
            if (-not $after) { return $false }
            foreach ($step in 'returnCode', 'install') {
                if ($StepStates[$step] -in 'completed', 'completedAfterRetry') { return $true }
            }
            return $false
        }
        'afterUpdateStart' {
            foreach ($other in $Attempt.Items) { if ($other.M.PatternId -eq 'wu.sys' -and $other.M.Captures['eventId'] -eq '43' -and $other.M.SortKey -lt $key) { return $true } }
            return $false
        }
        'afterUpdateRestart' {
            foreach ($other in $Attempt.Items) { if ($other.M.PatternId -eq 'wu.restart' -and $other.M.SortKey -lt $key) { return $true } }
            return $false
        }
        'webExceptionOnThread' {
            foreach ($other in (Get-ITPatternMatchList -Index $Context.Index -PatternId 'ime.req.webex')) {
                if ($other.Source -eq $Item.M.Source -and $other.Thread -eq $Item.M.Thread -and $other.SortKey -lt $key -and $other.Captures['status']) { return $true }
            }
            return $false
        }
        'reportSentOnThread' {
            # The draft says "on the same thread", but in the D packages the acknowledgement is written by another
            # thread (the send is asynchronous) as the next record. Accepted: the first w32.report.ok in the same
            # log after the payload, within 200 records, with no other payload between them.
            $nextPayload = [long]::MaxValue
            foreach ($other in (Get-ITPatternMatchList -Index $Context.Index -PatternId 'w32.report.payload')) {
                if ($other.Source -eq $Item.M.Source -and $other.Seq -gt $Item.M.Seq -and $other.Seq -lt $nextPayload) { $nextPayload = $other.Seq }
            }
            foreach ($other in (Get-ITPatternMatchList -Index $Context.Index -PatternId 'w32.report.ok')) {
                if ($other.Source -eq $Item.M.Source -and $other.Seq -gt $Item.M.Seq -and $other.Seq -lt $nextPayload -and $other.Seq - $Item.M.Seq -lt 200) { return $true }
            }
            return $false
        }
        'noEarlierProfileOk' {
            foreach ($other in $Attempt.Items) { if ($other.M.PatternId -eq 'ap.profile.ok' -and $other.M.SortKey -lt $key) { return $false } }
            return $true
        }
        'valueSkipUserStatusPage' { return ($Item.M.Captures['valueName'] -eq 'SkipUserStatusPage') }
        'valuePageStatus' { return ($Item.M.Captures['valueName'] -eq 'PageStatus') }
    }
    $false
}

function Get-ITMatchCode {
    <#
    .SYNOPSIS
        The code a match carries (error code, exit code, HRESULT or HTTP status), as text, or nothing.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] $Match)
    if ($null -eq $Match) { return $null }
    foreach ($name in 'errorCode', 'exitCode', 'hresult', 'status', 'code', 'result') {
        $value = $Match.Captures[$name]
        if ($null -eq $value) { continue }
        $text = [string]$value
        if ($text -match '^(?:-?\d+|0x[0-9A-Fa-f]+)$' -and $text -ne 'null') { return $text }
    }
    $null
}

function Measure-ITFlowAttempt {
    <#
    .SYNOPSIS
        Sets the state of every step of a flow for one attempt, from the attempt's matches and the flow's rules.
    .DESCRIPTION
        For each step, the rules that match a record of the attempt give hits. The latest hit decides, with these
        refinements: a failure or retry followed by success is completedAfterRetry; retries that end failed are failed
        with an inner loop; several failures with the same code are a loop. Records of patterns that are not Observed
        are kept as unproven evidence and never set a state. A step without hits is completedImplied when a step that
        lists it in impliedBy... is listed in its impliedBy and has direct evidence, notReached after a failure, skipped
        after a rule ended the flow, and noEvidence otherwise, with the reason (source missing, log not covering the
        time, or no record). A step left in progress is completed when a later step has its own record (it moved on),
        and noEvidence when a later attempt started without an end record.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] $Instance,
        [Parameter(Mandatory)] $Attempt,
        [Parameter(Mandatory)] $Context,
        [switch] $Latest
    )
    $flow = $Instance.Flow
    $maxEvidence = [int](Get-ITPropertyValue $Context.Knowledge.Limits 'evidencePerStep')
    if ($maxEvidence -le 0) { $maxEvidence = 12 }
    $loopMinimum = [Math]::Max(2, $Context.Knowledge.LoopMinimum)

    # Items in order (time where comparable, then source and record order).
    $items = $Attempt.Items.ToArray()
    if ($items.Count -gt 1) {
        $keys = [decimal[]]@(foreach ($item in $items) { $item.M.SortKey })
        $items = Get-ITStableOrder -Key $keys -Item $items
    }
    # Positions in $items by pattern; whether a rule took a record is kept by position. Custom objects are never keys:
    # every [pscustomobject] has the same hash code, so a hashtable keyed by them is searched end to end on each use.
    $byPattern = @{}
    for ($i = 0; $i -lt $items.Count; $i++) {
        $list = $byPattern[$items[$i].M.PatternId]
        if ($null -eq $list) { $list = [System.Collections.Generic.List[int]]::new(); $byPattern[$items[$i].M.PatternId] = $list }
        $list.Add($i)
    }
    $accepted = [bool[]]::new($items.Count)

    $steps = $Instance.Extra['Steps']
    if ($null -eq $steps) {
        $steps = $flow.Steps
        if ($null -ne $Instance.Variant) { $steps = @(foreach ($step in $flow.Steps) { if ($Instance.Variant.Steps -contains $step.Id) { $step } }) }
        $Instance.Extra['Steps'] = $steps
    }
    $stepStates = @{}
    $results = [System.Collections.Generic.List[object]]::new()
    $endedBy = $null
    foreach ($step in $steps) {
        $hits = [System.Collections.Generic.List[object]]::new()
        $unproven = [System.Collections.Generic.List[object]]::new()
        foreach ($rule in $step.Rules) {
            if (-not $rule.Usable) { continue }
            $candidates = $byPattern[$rule.PatternId]
            if ($null -eq $candidates) { continue }
            foreach ($position in $candidates) {
                $item = $items[$position]
                if ($rule.When.Count -gt 0) {
                    # Test-ITCondition for each condition, written out: this runs for every record of every attempt.
                    $meets = $true
                    foreach ($condition in $rule.When) {
                        $value = $item.M.Captures[$condition.Name]
                        if ($null -eq $value) { $meets = $false; break }
                        $regex = $condition.Regex
                        foreach ($token in $condition.Tokens) {
                            $part = $Instance.KeyParts[$token]
                            if ($null -eq $part) { $meets = $false; break }
                            $regex = $regex.Replace("<$token>", [regex]::Escape([string]$part))
                        }
                        if (-not $meets -or -not ([string]$value -match $regex)) { $meets = $false; break }
                    }
                    if (-not $meets) { continue }
                }
                $accepted[$position] = $true
                if ($rule.Position -and -not (Test-ITRuleCheck -Check $rule.Position -Item $item -Attempt $Attempt -Context $Context -StepStates $stepStates)) { continue }
                if ($rule.Requires -and -not (Test-ITRuleCheck -Check $rule.Requires -Item $item -Attempt $Attempt -Context $Context -StepStates $stepStates)) { continue }
                if (-not $rule.Pattern.Proves) { $unproven.Add([pscustomobject]@{ Rule = $rule; Item = $item }); continue }
                $hits.Add([pscustomobject]@{ Rule = $rule; Item = $item })
            }
        }
        $hitArray = $hits.ToArray()
        if ($hitArray.Count -gt 1) {
            $keys = [decimal[]]@(foreach ($hit in $hitArray) { $hit.Item.M.SortKey })
            $hitArray = Get-ITStableOrder -Key $keys -Item $hitArray
        }
        # Registry records are a snapshot taken before the logs were copied: when the log has records for the step,
        # they decide, and a registry record that disagrees is kept as conflicting evidence.
        $conflict = $false
        $deciders = $hitArray
        $registryCount = 0
        foreach ($hit in $hitArray) { if ($hit.Item.M.Pattern.Kind -eq 'registry') { $registryCount++ } }
        if ($registryCount -gt 0 -and $registryCount -lt $hitArray.Count) {
            $logHits = [System.Collections.Generic.List[object]]::new()
            $registryHits = [System.Collections.Generic.List[object]]::new()
            foreach ($hit in $hitArray) { if ($hit.Item.M.Pattern.Kind -eq 'registry') { $registryHits.Add($hit) } else { $logHits.Add($hit) } }
            $deciders = $logHits.ToArray()
            $lastLogState = $deciders[$deciders.Count - 1].Rule.State
            foreach ($hit in $registryHits) { if (($hit.Rule.State -eq 'failed') -ne ($lastLogState -eq 'failed')) { $conflict = $true } }
        }

        $state = $null
        $basis = 'none'
        $decidingHit = $null
        $loop = $null
        $note = $null
        if ($deciders.Count -gt 0) {
            $decidingHit = $deciders[$deciders.Count - 1]
            $last = $decidingHit.Rule.State
            $repeating = [System.Collections.Generic.List[object]]::new()
            $failed = [System.Collections.Generic.List[object]]::new()
            foreach ($hit in $deciders) {
                if ($hit.Rule.State -eq 'repeating') { $repeating.Add($hit) }
                elseif ($hit.Rule.State -eq 'failed') { $failed.Add($hit) }
            }
            $basis = 'direct'
            if ($repeating.Count -gt 0) {
                $count = $repeating.Count
                foreach ($hit in $repeating) {
                    $retry = $hit.Item.M.Captures['retry']
                    $number = 0
                    if ($null -ne $retry -and [int]::TryParse([string]$retry, [ref] $number) -and $number + 1 -gt $count) { $count = $number + 1 }
                }
                $loop = [pscustomobject]@{ Kind = 'inner'; Count = $count; FirstUtc = $repeating[0].Item.M.TimeUtc; LastUtc = $repeating[$repeating.Count - 1].Item.M.TimeUtc; Code = $null }
                if ($last -eq 'failed') { $state = 'failed' }
                elseif ($last -eq 'completed') { $state = 'completedAfterRetry' }
                else { $state = 'repeating' }
            }
            elseif ($failed.Count -gt 0) {
                if ($last -eq 'completed') { $state = 'completedAfterRetry' }
                elseif ($last -eq 'failed') {
                    $state = 'failed'
                    if ($failed.Count -ge $loopMinimum) {
                        $codes = New-Object 'System.Collections.Generic.HashSet[string]'
                        foreach ($hit in $failed) { $null = $codes.Add([string](Get-ITMatchCode -Match $hit.Item.M)) }
                        if ($codes.Count -le 1) {
                            $loopCode = $null
                            foreach ($value in $codes) { if ($value) { $loopCode = $value } }
                            $loop = [pscustomobject]@{ Kind = 'inner'; Count = $failed.Count; FirstUtc = $failed[0].Item.M.TimeUtc; LastUtc = $failed[$failed.Count - 1].Item.M.TimeUtc; Code = $loopCode }
                        }
                    }
                }
                else { $state = $last }
            }
            else { $state = $last }
            if ($state -eq 'noEvidence') { $basis = 'none'; $note = $decidingHit.Rule.Note }
            if ($decidingHit.Rule.EndsFlow) { $endedBy = [pscustomobject]@{ Step = $step.Id; As = $decidingHit.Rule.EndsFlow } }
        }
        $code = $null
        if ($null -ne $decidingHit) { $code = Get-ITMatchCode -Match $decidingHit.Item.M }
        if ($null -eq $code -and $state -eq 'repeating') {
            # A retry record without a code ('lpExitCode is defined as Retry') follows the record with the code
            # ('lpExitCode 1618') on the same thread: take the code from up to three records before it (threadSequence).
            $hitMatch = $decidingHit.Item.M
            if ($null -ne $hitMatch.Thread) {
                for ($k = $items.Count - 1; $k -ge 0; $k--) {
                    $candidate = $items[$k].M
                    if ($candidate.SortKey -ge $hitMatch.SortKey -or $candidate.Source -ne $hitMatch.Source -or $candidate.Thread -ne $hitMatch.Thread) { continue }
                    if ($hitMatch.Seq - $candidate.Seq -gt 3) { break }
                    $found = Get-ITMatchCode -Match $candidate
                    if ($found) { $code = $found; break }
                }
            }
        }
        if ($null -ne $loop -and $null -eq $loop.Code) { $loop.Code = $code }
        $confidence = $null
        if ($null -ne $decidingHit) {
            $linkName = $decidingHit.Item.Link
            if ($decidingHit.Rule.Link -eq 'timeOnly') { $linkName = 'timeOnly' }
            $confidence = Get-ITLinkConfidence -Link $linkName
            if ($conflict) { $confidence = Get-ITLowerConfidence -Confidence $confidence }
        }
        $drawZone = $step.Zone
        if ($null -ne $decidingHit -and ($state -eq 'failed' -or $state -eq 'repeating')) {
            if ($decidingHit.Rule.DrawZone) { $drawZone = $decidingHit.Rule.DrawZone }
            if ($null -ne $decidingHit.Rule.DrawZoneByCode -and $code) {
                $byCode = Get-ITPropertyValue $decidingHit.Rule.DrawZoneByCode $code.ToLowerInvariant()
                if ($byCode) { $drawZone = [string]$byCode }
            }
        }
        # Evidence objects are made when a step is shown (Get-ITStepEvidence): most attempts are never shown.
        $evidenceHits = $hitArray
        if ($evidenceHits.Count -gt $maxEvidence) {
            $head = [int][Math]::Floor($maxEvidence / 2)
            $evidenceHits = [object[]](@($hitArray[0..($head - 1)]) + @($hitArray[($hitArray.Count - ($maxEvidence - $head))..($hitArray.Count - 1)]))
        }
        $unprovenHits = $unproven.ToArray()
        if ($unprovenHits.Count -gt 3) { $unprovenHits = [object[]]$unprovenHits[0..2] }
        $result = [pscustomobject]@{
            PSTypeName  = 'IntuneTroubleshooter.FlowStep'
            Id          = $step.Id
            Label       = $step.Label
            Zone        = $step.Zone
            DrawZone    = $drawZone
            Component   = $step.Component
            Optional    = $step.Optional
            State       = $state
            Basis       = $basis
            Confidence  = $confidence
            Code        = $code
            Loop        = $loop
            Note        = $note
            ConflictingEvidence = $conflict
            ImpliedBy   = $null
            Records     = $hitArray.Count
            FirstUtc    = $(if ($hitArray.Count) { $hitArray[0].Item.M.TimeUtc })
            LastUtc     = $(if ($hitArray.Count) { $hitArray[$hitArray.Count - 1].Item.M.TimeUtc })
            Evidence    = $null
            Unproven    = $null
            Hits        = $hitArray
            EvidenceHits = $evidenceHits
            UnprovenHits = $unprovenHits
            Definition  = $step
        }
        $results.Add($result)
        if ($state) { $stepStates[$step.Id] = $state }
    }

    # Second pass: steps without a state, and steps left in progress.
    $array = $results.ToArray()
    $endIndex = -1
    if ($null -ne $endedBy) { for ($i = 0; $i -lt $array.Count; $i++) { if ($array[$i].Id -eq $endedBy.Step) { $endIndex = $i } } }
    # A failure counts for the attempt unless a later step that marks the flow's goal (outcomes in AnalysisRules.json)
    # completed with its own record: a user token failure while the check-in succeeded is supporting evidence only.
    $outcomeDefinition = $Context.Knowledge.Outcomes[$flow.Id]
    $goalSteps = @()
    $statusSteps = @()
    if ($null -ne $outcomeDefinition) { $goalSteps = $outcomeDefinition.Steps; $statusSteps = $outcomeDefinition.StatusSteps }
    $superseded = [bool[]]::new($array.Count)
    $goalReached = $false
    for ($i = $array.Count - 1; $i -ge 0; $i--) {
        $superseded[$i] = $goalReached
        if ($goalSteps -contains $array[$i].Id -and $array[$i].Basis -eq 'direct' -and $array[$i].State -in 'completed', 'completedAfterRetry') { $goalReached = $true }
    }
    $failIndex = -1
    for ($i = 0; $i -lt $array.Count; $i++) { if ($array[$i].State -eq 'failed' -and $array[$i].Basis -eq 'direct' -and -not $superseded[$i]) { $failIndex = $i; break } }
    $direct = @{}
    foreach ($result in $array) { if ($result.Basis -eq 'direct') { $direct[$result.Id] = $result } }
    for ($i = 0; $i -lt $array.Count; $i++) {
        $result = $array[$i]
        if ($result.State -eq 'inProgress') {
            $later = $false
            # A status report carries whatever state the app is in (also 'in progress'), so it proves nothing ended.
            for ($j = $i + 1; $j -lt $array.Count; $j++) { if ($array[$j].Basis -eq 'direct' -and $array[$j].State -ne 'noEvidence' -and $statusSteps -notcontains $array[$j].Id) { $later = $true; break } }
            # A record that ends the attempt (attempt.closes) after the step's last record: the step is not running, but
            # nothing shows how it ended (for example an exit code of a type the rules do not know).
            $closedBy = $null
            if (-not $later -and $result.Hits.Count -gt 0) {
                $lastKey = $result.Hits[$result.Hits.Count - 1].Item.M.SortKey
                foreach ($name in $flow.Closes) {
                    $list = $byPattern[$name]
                    if ($null -eq $list) { continue }
                    foreach ($position in $list) { if ($items[$position].M.SortKey -gt $lastKey) { $closedBy = $items[$position].M; break } }
                    if ($null -ne $closedBy) { break }
                }
            }
            if ($later) {
                $result.State = 'completed'
                $result.Basis = 'startedAndFollowed'
                $result.Note = 'Started, and a later step has its own record, so this step ended.'
            }
            elseif ($null -ne $closedBy) {
                $result.State = 'noEvidence'
                $result.Basis = 'none'
                $result.Note = "Started, and the attempt ended after it ($($closedBy.PatternId)), but no record shows how this step ended."
            }
            elseif (-not $Latest) {
                $result.State = 'noEvidence'
                $result.Basis = 'none'
                $result.Note = 'Started, but no end record before the next attempt.'
            }
            elseif ($null -ne $Context.EvidenceEndUtc -and $null -ne $result.LastUtc -and ($Context.EvidenceEndUtc - $result.LastUtc).TotalHours -gt 24) {
                # 'In progress' needs the log to cover the time up to collection; a start a day or more before the end
                # of the evidence with nothing after it is not known to be running.
                $result.State = 'noEvidence'
                $result.Basis = 'none'
                $result.Note = 'Started more than 24 hours before the end of the evidence, with no end record since.'
            }
            continue
        }
        if ($null -ne $result.State) { continue }
        if ($endIndex -ge 0 -and $i -gt $endIndex) {
            $result.State = 'skipped'
            $result.Note = $(if ($endedBy.As -eq 'notApplicable') { 'Not needed: the flow ended as not applicable.' } else { 'Not needed: the flow ended completed (already in place).' })
            continue
        }
        if ($failIndex -ge 0 -and $i -gt $failIndex) {
            $result.State = 'notReached'
            $result.Note = "An earlier step ($($array[$failIndex].Label)) failed in this attempt."
            continue
        }
        $step = $result.Definition
        $implying = $null
        foreach ($name in $step.ImpliedBy) {
            $candidate = $direct[$name]
            if ($null -ne $candidate -and $candidate.State -ne 'noEvidence') { $implying = $candidate; break }
        }
        if ($null -ne $implying) {
            $result.State = 'completedImplied'
            $result.Basis = 'implied'
            $result.Confidence = $implying.Confidence
            $result.ImpliedBy = [pscustomobject]@{ Step = $implying.Id; Label = $implying.Label; From = $implying }
            $result.Note = "No record of its own; implied by '$($implying.Label)', which cannot happen without it."
            continue
        }
        $result.State = 'noEvidence'
        $result.Note = Get-ITStepCoverageNote -Step $step -Attempt $Attempt -Context $Context
    }

    # Records that no rule accepted, where a rule of this flow failed on one condition only: the value of that field is
    # unrecognised unless AnalysisRules.json knows it (knownValues). Fields that hold IDs of other apps are not values.
    $stepIds = $null
    for ($position = 0; $position -lt $items.Count; $position++) {
        if ($accepted[$position]) { continue }
        $item = $items[$position]
        $pattern = $item.M.Pattern
        # The rules of this flow's steps (variant included) that could have taken the record, worked out once.
        $ruleKey = "nearMiss|$($flow.Id)|$(if ($null -ne $Instance.Variant) { $Instance.Variant.Id })|$($pattern.Id)"
        $nearRules = $Context.Stats[$ruleKey]
        if ($null -eq $nearRules) {
            if ($null -eq $stepIds) { $stepIds = @(foreach ($step in $steps) { $step.Id }) }
            $nearRules = @(foreach ($rule in $pattern.UsedBy) { if ($rule.Flow -eq $flow.Id -and $rule.When.Count -gt 0 -and $stepIds -contains $rule.Step) { $rule } })
            $Context.Stats[$ruleKey] = $nearRules
        }
        if ($nearRules.Count -eq 0) { continue }
        $candidates = [System.Collections.Generic.List[string]]::new()
        foreach ($rule in $nearRules) {
            $failedName = $null
            $failedCount = 0
            foreach ($condition in $rule.When) {
                if (-not (Test-ITCondition $condition $item.M $Instance)) { $failedCount++; $failedName = $condition.Name }
            }
            if ($failedCount -eq 1 -and -not $candidates.Contains($failedName)) { $candidates.Add($failedName) }
        }
        if ($candidates.Count -eq 0) { continue }
        $known = $Context.Knowledge.KnownValues[$pattern.Id]
        foreach ($name in $candidates) {
            if ($name -in 'appIds', 'appId') { continue }
            $value = $item.M.Captures[$name]
            if ($null -eq $value -or [string]$value -eq '') { continue }
            $value = [string]$value
            $isKnown = $false
            if ($null -ne $known -and $null -ne $known[$name]) {
                foreach ($entry in $known[$name]) {
                    if ($entry.StartsWith('^')) { if ($value -match $entry) { $isKnown = $true } }
                    elseif ($entry -ceq $value) { $isKnown = $true }
                }
            }
            if (-not $isKnown) {
                $Instance.Unrecognised.Add([pscustomobject]@{ Pattern = $pattern.Id; Field = $name; Value = (Format-ITFoundValue $value); Source = $item.M.Source; Flow = $flow.Id })
            }
        }
    }

    # The failing step: the last failure that counts for the attempt; else the last step that kept repeating.
    $failing = $null
    for ($i = 0; $i -lt $array.Count; $i++) { if ($array[$i].State -eq 'failed' -and $array[$i].Basis -eq 'direct' -and -not $superseded[$i]) { $failing = $array[$i] } }
    if ($null -eq $failing) { foreach ($result in $array) { if ($result.State -eq 'repeating' -and $result.Basis -eq 'direct') { $failing = $result } } }
    $current = $null
    foreach ($result in $array) { if ($result.Basis -in 'direct', 'startedAndFollowed' -or $result.State -in 'inProgress', 'repeating') { $current = $result } }
    $startUtc = $null
    $endUtc = $null
    foreach ($item in $items) {
        $time = $item.M.TimeUtc
        if ($null -eq $time) { continue }
        if ($null -eq $startUtc) { $startUtc = $time }
        $endUtc = $time
    }
    [pscustomobject]@{
        PSTypeName  = 'IntuneTroubleshooter.FlowAttempt'
        Index       = $Attempt.Index
        Steps       = $array
        EndedBy     = $endedBy
        FailingStep = $failing
        CurrentStep = $current
        StartUtc    = $startUtc
        EndUtc      = $endUtc
        Records     = $items.Count
    }
}

function Get-ITStepCoverageNote {
    <#
    .SYNOPSIS
        Why a step has no evidence: its source is not in the package, the log does not cover the attempt's time, or no
        record was found.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] $Step, [Parameter(Mandatory)] $Attempt, [Parameter(Mandatory)] $Context)
    # What does not depend on the attempt is worked out once per step.
    $cacheKey = "coverage|$($Step.Rules.Count)|$($Step.Id)|" + $(if ($Step.Rules.Count) { $Step.Rules[0].Flow })
    $static = $Context.Stats[$cacheKey]
    if ($null -eq $static) {
        $sources = [System.Collections.Generic.List[string]]::new()
        $notRead = $null
        $unverified = $false
        foreach ($rule in $Step.Rules) {
            if ($null -eq $rule.Pattern) { continue }
            foreach ($name in $rule.Pattern.Source) { if ($name -and -not $sources.Contains($name)) { $sources.Add($name) } }
            if ($rule.Pattern.NotReadReason -and -not $notRead) { $notRead = $rule.Pattern.NotReadReason }
            if ($rule.Pattern.Status -eq 'Unverified') { $unverified = $true }
        }
        $present = [System.Collections.Generic.List[object]]::new()
        foreach ($name in $sources) { $status = $Context.Coverage[$name]; if ($null -ne $status -and $status.Present) { $present.Add($status) } }
        $text = $null
        if ($sources.Count -eq 0) {
            if ($notRead) { $text = "No evidence: $notRead" }
            elseif ($unverified) { $text = 'No evidence: the records for this step are not known (Unverified), so it cannot be shown.' }
            else { $text = 'No evidence: nothing on the device records this step.' }
        }
        elseif ($present.Count -eq 0) { $text = "No evidence: $($sources -join ', ') is not in the package." }
        $static = [pscustomobject]@{ Text = $text; Present = $present.ToArray() }
        $Context.Stats[$cacheKey] = $static
    }
    if ($static.Text) { return $static.Text }
    $start = $null
    foreach ($item in $Attempt.Items) { $time = $item.M.TimeUtc; if ($null -ne $time -and ($null -eq $start -or $time -lt $start)) { $start = $time } }
    if ($null -ne $start) {
        $covered = $false
        foreach ($status in $static.Present) {
            # Within 60 minutes of the log's period. The times are subtracted, not moved with AddMinutes, which throws for
            # a record dated at the edge of what a date can hold (12-31-9999 in a log line) and lost the whole flow.
            if ($null -eq $status.FirstUtc -or $null -eq $status.LastUtc -or (($start - $status.LastUtc).TotalMinutes -le 60 -and ($status.FirstUtc - $start).TotalMinutes -le 60)) { $covered = $true; break }
        }
        if (-not $covered) {
            # The periods are written only when the note needs them: this runs for every step without evidence.
            $culture = [Globalization.CultureInfo]::InvariantCulture
            $windows = @(foreach ($status in $static.Present) { "$($status.Name) $($status.FirstUtc.ToString('yyyy-MM-dd HH:mm', $culture)) to $($status.LastUtc.ToString('yyyy-MM-dd HH:mm', $culture)) UTC" })
            return "No evidence: the log does not cover this time ($($windows -join '; '))."
        }
    }
    'No evidence: no record for this step was found.'
}

function Get-ITStepEvidence {
    <#
    .SYNOPSIS
        The evidence of an evaluated step (up to limits.evidencePerStep records, first and last), made on first use.
    #>
    [CmdletBinding()]
    param([AllowNull()] $Step)
    if ($null -eq $Step) { return , @() }
    if ($null -eq $Step.Evidence) {
        $Step.Evidence = @(foreach ($hit in @($Step.EvidenceHits)) { if ($null -ne $hit) { New-ITAnalysisEvidence -Match $hit.Item.M -Link $hit.Item.Link -Note $hit.Rule.Note } })
    }
    , @($Step.Evidence)
}

function Get-ITFirstEvidence {
    <#
    .SYNOPSIS
        The first evidence record of an evaluated step, or nothing.
    #>
    [CmdletBinding()]
    param([AllowNull()] $Step)
    $evidence = Get-ITStepEvidence -Step $Step
    if ($evidence.Count -gt 0) { return $evidence[0] }
    $null
}

function Get-ITStepUnproven {
    <#
    .SYNOPSIS
        Records of patterns that are not Observed that matched a step: shown, never used for its state.
    #>
    [CmdletBinding()]
    param([AllowNull()] $Step)
    if ($null -eq $Step) { return , @() }
    if ($null -eq $Step.Unproven) {
        $Step.Unproven = @(foreach ($hit in @($Step.UnprovenHits)) { if ($null -ne $hit) { New-ITAnalysisEvidence -Match $hit.Item.M -Link $hit.Item.Link -Note "Pattern $($hit.Rule.PatternId) is $($hit.Rule.Pattern.Status): shown, never used to set the step's state." } })
    }
    , @($Step.Unproven)
}
