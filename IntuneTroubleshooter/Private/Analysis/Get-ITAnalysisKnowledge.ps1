function Get-ITAnalysisKnowledge {
    <#
    .SYNOPSIS
        The analysis engine's knowledge: Data/IssueFlows.json and Data/AnalysisRules.json, checked and compiled, read
        once per module load.
    .DESCRIPTION
        Reading either file is isolated. A file that cannot be read stops the analysis with the file name and the reason
        (there is nothing to analyse with). What is read but not understood (a pattern whose regex does not compile, a
        rule naming a state, pattern, position or requirement the engine does not know) disables only that pattern or
        rule and is listed in Problems, which the analysis result reports under Limits.

        -IssueFlowsPath and -RulesPath read other copies (tests use altered ones); they are not cached.
    #>
    [CmdletBinding()]
    param(
        [string] $IssueFlowsPath,
        [string] $RulesPath,
        [switch] $Force
    )
    $default = -not $IssueFlowsPath -and -not $RulesPath
    if ($default -and -not $Force -and $null -ne $script:ITAnalysisKnowledge) { return $script:ITAnalysisKnowledge }
    if (-not $IssueFlowsPath) { $IssueFlowsPath = Join-Path -Path $script:ModuleRoot -ChildPath 'Data/IssueFlows.json' }
    if (-not $RulesPath) { $RulesPath = Join-Path -Path $script:ModuleRoot -ChildPath 'Data/AnalysisRules.json' }
    $documents = @{}
    foreach ($entry in @(@('IssueFlows', $IssueFlowsPath), @('AnalysisRules', $RulesPath))) {
        try { $documents[$entry[0]] = ConvertFrom-ITJson -Text ([System.IO.File]::ReadAllText($entry[1])) }
        catch { throw "The analysis data file '$($entry[1])' could not be read: $($_.Exception.GetBaseException().Message)" }
    }
    $knowledge = New-ITAnalysisKnowledge -IssueFlows $documents['IssueFlows'] -Rules $documents['AnalysisRules']
    if ($default) { $script:ITAnalysisKnowledge = $knowledge }
    $knowledge
}

function Get-ITAnalysisModeName {
    <#
    .SYNOPSIS
        The names of the analysis modes, 'All' first and the others in ordinal order, for tab completion of -Mode.
    .DESCRIPTION
        Taken from the compiled knowledge when it is already loaded. Otherwise only the 'modes' of
        Data/AnalysisRules.json are read, without compiling the flows, which takes seconds: a Tab press must not. The
        names are kept for the module load. Throws when the file cannot be read or has no modes; the completer offers
        nothing then, and running the command reports the data (AnalysisDataNotReadable, UnknownMode).
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param()
    if ($null -ne $script:ITAnalysisModeNames) { return $script:ITAnalysisModeNames }
    $names = $null
    if ($null -ne $script:ITAnalysisKnowledge) { $names = [string[]]@($script:ITAnalysisKnowledge.Modes.Keys) }
    else {
        $path = Join-Path -Path $script:ModuleRoot -ChildPath 'Data/AnalysisRules.json'
        $modes = Get-ITPropertyValue (ConvertFrom-ITJson -Text ([System.IO.File]::ReadAllText($path))) 'modes'
        if ($null -eq $modes) { throw "'$path' has no modes." }
        $names = [string[]]@(foreach ($property in $modes.PSObject.Properties) { [string]$property.Name })
    }
    if ($names.Count -eq 0) { throw 'The analysis data defines no mode.' }
    [Array]::Sort($names, [System.StringComparer]::Ordinal)
    $script:ITAnalysisModeNames = [string[]]@(@($names | Where-Object { $_ -ceq 'All' }) + @($names | Where-Object { $_ -cne 'All' }))
    $script:ITAnalysisModeNames
}

function Resolve-ITAnalysisMode {
    <#
    .SYNOPSIS
        The modes a person asked for, by the names of the analysis data: each once, in the order of -Names, and only 'All'
        when it is among them.
    .OUTPUTS
        An object with Names (string[]), Text (the names joined with a comma, as the result's Mode holds them) and Unknown
        (the first name the data does not have, or null).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyString()][string[]] $Mode, [Parameter(Mandatory)][string[]] $Names)
    $unknown = $null
    foreach ($given in $Mode) { if ($Names -notcontains $given) { $unknown = [string]$given; break } }
    $ordered = [string[]]@(@($Names | Where-Object { $_ -eq 'All' }) + @($Names | Where-Object { $_ -ne 'All' } | Sort-Object))
    $chosen = [string[]]@($ordered | Where-Object { $Mode -contains $_ })
    if ($chosen -contains 'All') { $chosen = [string[]]@('All') }
    [pscustomobject]@{ Names = $chosen; Text = ($chosen -join ', '); Unknown = $unknown }
}

function Get-ITPropertyList {
    <#
    .SYNOPSIS
        The items of a property that holds a list, written one by one (nothing when the property is missing or null),
        so that @(Get-ITPropertyList $object 'name') is always a flat array. A single value is one item.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Position = 0)][AllowNull()] $InputObject,
        [Parameter(Mandatory, Position = 1)][string] $Name
    )
    $value = Get-ITPropertyValue $InputObject $Name
    if ($null -eq $value) { return }
    foreach ($item in $value) { $item }
}

function ConvertTo-ITPatternRegex {
    <#
    .SYNOPSIS
        Expands the macros of IssueFlows.json (%GUID%) in a regex.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()][string] $Pattern, [hashtable] $Macros = @{})
    if ($null -eq $Pattern) { return $null }
    $text = $Pattern
    foreach ($name in $Macros.Keys) { $text = $text.Replace($name, $Macros[$name]) }
    $text
}

function Get-ITRegexHead {
    <#
    .SYNOPSIS
        The literal text an anchored regex starts with, used to find patterns that can match the same record.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][string] $Pattern)
    if (-not $Pattern.StartsWith('^')) { return $null }
    $builder = New-Object System.Text.StringBuilder
    $index = 1
    while ($index -lt $Pattern.Length) {
        $character = $Pattern[$index]
        if ($character -eq '\') {
            if ($index + 1 -ge $Pattern.Length) { break }
            $next = $Pattern[$index + 1]
            if ([char]::IsLetterOrDigit($next)) { break }
            $null = $builder.Append($next)
            $index += 2
            continue
        }
        if ('[(.*+?{|$)'.IndexOf($character) -ge 0) { break }
        $null = $builder.Append($character)
        $index++
    }
    # A quantifier applies to the character before it, which is then not certain.
    if ($index -lt $Pattern.Length -and '*?{'.IndexOf($Pattern[$index]) -ge 0 -and $builder.Length -gt 0) { $builder.Length-- }
    $builder.ToString()
}

function New-ITAnalysisKnowledge {
    <#
    .SYNOPSIS
        Checks and compiles the flow definitions and engine rules into what Find-ITPatternMatch and the flow evaluation
        use. Never throws for content: what it cannot use is listed in Problems and left out.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Builds an in-memory object only.')]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseLiteralInitializerForHashtable', '', Justification = 'Pattern and flow IDs are case-sensitive; a literal is case-insensitive.')]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] $IssueFlows,
        [Parameter(Mandatory)] $Rules,
        # The flows the engine has a keyer for, each reported when the data does not define it. The Windows flows unless
        # given: the Mac data (Get-ITMacAnalysisKnowledge) names its own.
        [string[]] $RequiredFlow = @('win32App', 'lobApp', 'platformScript', 'remediation', 'cspPolicy', 'compliance', 'windowsUpdate', 'imeCheckIn', 'mdmSync', 'enrollment', 'autopilotEsp', 'autopilotDevicePreparation')
    )
    $problems = [System.Collections.Generic.List[string]]::new()
    $ordinal = [System.StringComparer]::Ordinal

    $flowsVersion = [string](Get-ITPropertyValue $IssueFlows 'version')
    $supported = @(Get-ITPropertyList (Get-ITPropertyValue $Rules 'issueFlows') 'supportedVersions')
    if ($supported -notcontains $flowsVersion) {
        $problems.Add("IssueFlows.json is version '$(Format-ITFoundValue $flowsVersion)', which this engine was not built for (it knows $($supported -join ', ')). Flows are evaluated as far as they are understood.")
    }

    $macros = @{}
    $macroObject = Get-ITPropertyValue (Get-ITPropertyValue $IssueFlows 'conventions') 'macros'
    if ($null -ne $macroObject) { foreach ($property in $macroObject.PSObject.Properties) { $macros[$property.Name] = [string]$property.Value } }

    $stateIds = New-Object System.Collections.Hashtable ($ordinal)
    foreach ($state in @(Get-ITPropertyList $IssueFlows 'states')) { $stateId = [string](Get-ITPropertyValue $state 'id'); if ($stateId) { $stateIds[$stateId] = $true } }
    foreach ($required in 'completed', 'completedImplied', 'failed', 'repeating', 'completedAfterRetry', 'inProgress', 'notReached', 'skipped', 'noEvidence') {
        if (-not $stateIds.ContainsKey($required)) { $problems.Add("IssueFlows.json does not define the state '$required' that the engine uses.") }
    }

    # Where each file named by a pattern is read from.
    $sourceMap = New-Object System.Collections.Hashtable ([System.StringComparer]::OrdinalIgnoreCase)
    $sourcesObject = Get-ITPropertyValue $Rules 'sources'
    if ($null -ne $sourcesObject) { foreach ($property in $sourcesObject.PSObject.Properties) { $sourceMap[$property.Name] = $property.Value } }
    $notRead = New-Object System.Collections.Hashtable ([System.StringComparer]::OrdinalIgnoreCase)
    $notReadObject = Get-ITPropertyValue $Rules 'sourcesNotRead'
    if ($null -ne $notReadObject) { foreach ($property in $notReadObject.PSObject.Properties) { $notRead[$property.Name] = [string]$property.Value } }

    $patterns = New-Object System.Collections.Hashtable ($ordinal)
    $patternOrder = [System.Collections.Generic.List[string]]::new()
    foreach ($definition in @(Get-ITPropertyList $IssueFlows 'patterns')) {
        $id = [string](Get-ITPropertyValue $definition 'id')
        if (-not $id) { $problems.Add('IssueFlows.json has a pattern without an id; it is not used.'); continue }
        if ($patterns.ContainsKey($id)) { $problems.Add("IssueFlows.json defines the pattern '$id' twice; the first is used."); continue }
        $kind = [string](Get-ITPropertyValue $definition 'kind')
        # 'log' is a record of a text log read the same way as an IME log: a message tried against the pattern's regex
        # (the Mac agent log, Data/IssueFlowsMac.json).
        if ($kind -ceq 'log') { $kind = 'ime' }
        $status = [string](Get-ITPropertyValue $definition 'status')
        if ($status -notin 'Observed', 'Documented', 'Unverified') {
            $problems.Add("Pattern '$id' has the status '$(Format-ITFoundValue $status)', which is not recognised; it is treated as Unverified and never proves a step.")
            $status = 'Unverified'
        }
        $pattern = [pscustomobject]@{
            Id            = $id
            Kind          = $kind
            Status        = $status
            Proves        = ($status -eq 'Observed')
            Usable        = $false
            Source        = $null
            NotReadReason = $null
            Regex         = $null
            MatchRegex    = $null
            Compiled      = $null
            CaptureNames  = [string[]]@()
            Head          = $null
            EventIds      = [int[]]@()
            Provider      = [string](Get-ITPropertyValue $definition 'provider')
            Where         = @()
            Fields        = [ordered]@{}
            KeyRegex      = $null
            ValueName     = [string](Get-ITPropertyValue $definition 'value')
            ValueNameRegex = $null
            ValueRegex    = $null
            MatchValueRegex = $null
            Link          = [string](Get-ITPropertyValue $definition 'link')
            Marker        = 'ITp' + $patternOrder.Count
            Overlaps      = @()
            UsedBy        = ([System.Collections.Generic.List[object]]::new())
        }
        $patterns[$id] = $pattern
        $patternOrder.Add($id)

        if ($kind -eq 'none') { continue }
        if ($kind -notin 'ime', 'event', 'registry', 'reportingEvents', 'textLine') {
            $problems.Add("Pattern '$id' has the kind '$(Format-ITFoundValue $kind)', which this engine cannot read; it is not used.")
            continue
        }
        # The pattern's files decide its source. All of a pattern's files must map to one source for IME logs that
        # share a format; a pattern on two IME logs is matched in both.
        $sources = [System.Collections.Generic.List[string]]::new()
        foreach ($file in @(Get-ITPropertyList $definition 'files')) {
            $fileName = [string]$file
            if (-not $sourceMap.ContainsKey($fileName)) {
                $problems.Add("Pattern '$id' names the file '$(Format-ITFoundValue $fileName)', which AnalysisRules.json does not map to a source; the pattern is not used for it.")
                continue
            }
            $mapped = $sourceMap[$fileName]
            if ($null -eq $mapped) {
                $reason = $notRead[$fileName]
                if (-not $reason) { $reason = "'$fileName' is not read by this module version." }
                $pattern.NotReadReason = $reason
                continue
            }
            if (-not $sources.Contains([string]$mapped)) { $sources.Add([string]$mapped) }
        }
        if ($sources.Count -eq 0) { continue }
        $pattern.Source = [string[]]$sources.ToArray()

        switch ($kind) {
            'ime' {
                $regex = ConvertTo-ITPatternRegex -Pattern ([string](Get-ITPropertyValue $definition 'regex')) -Macros $macros
                if (-not $regex) {
                    if ($status -ne 'Unverified') { $problems.Add("Pattern '$id' has no regex; it is not used.") }
                    continue
                }
                try { $compiled = New-Object System.Text.RegularExpressions.Regex($regex, [System.Text.RegularExpressions.RegexOptions]::CultureInvariant) }
                catch { $problems.Add("Pattern '$id' has a regex that does not compile: $(Format-ITFoundValue $_.Exception.GetBaseException().Message 300)"); continue }
                $pattern.Regex = $regex
                $pattern.MatchRegex = '(?-i)' + $regex
                $pattern.Compiled = $compiled
                $pattern.CaptureNames = [string[]]@($compiled.GetGroupNames() | Where-Object { $_ -notmatch '^\d+$' })
                $pattern.Head = Get-ITRegexHead -Pattern $regex
                $pattern.Usable = $true
            }
            'event' {
                $eventIds = @(Get-ITPropertyList $definition 'eventId')
                $ids = New-Object 'System.Collections.Generic.List[int]'
                $bad = $false
                foreach ($value in $eventIds) {
                    if ($null -eq $value) { continue }
                    $number = 0
                    if ([int]::TryParse([string]$value, [ref] $number)) { $ids.Add($number) } else { $bad = $true }
                }
                if ($bad) { $problems.Add("Pattern '$id' has an event ID that is not a whole number; it is not used."); continue }
                if ($ids.Count -eq 0) {
                    if ($status -ne 'Unverified') { $problems.Add("Pattern '$id' has no event ID; it is not used.") }
                    continue
                }
                $pattern.EventIds = [int[]]$ids.ToArray()
                $fieldsObject = Get-ITPropertyValue $definition 'fields'
                if ($null -ne $fieldsObject) { foreach ($property in $fieldsObject.PSObject.Properties) { $pattern.Fields[$property.Name] = [string]$property.Value } }
                $where = [System.Collections.Generic.List[object]]::new()
                $whereObject = Get-ITPropertyValue $definition 'where'
                $whereOk = $true
                if ($null -ne $whereObject) {
                    foreach ($property in $whereObject.PSObject.Properties) {
                        try { $null = New-Object System.Text.RegularExpressions.Regex([string]$property.Value) }
                        catch { $problems.Add("Pattern '$id' has a 'where' regex for '$($property.Name)' that does not compile; the pattern is not used. $(Format-ITFoundValue $_.Exception.GetBaseException().Message 300)"); $whereOk = $false; break }
                        $where.Add([pscustomobject]@{ Field = $property.Name; Regex = '(?-i)' + [string]$property.Value })
                    }
                }
                if (-not $whereOk) { continue }
                $pattern.Where = $where.ToArray()
                $names = [System.Collections.Generic.List[string]]::new()
                foreach ($name in $pattern.Fields.Keys) { $names.Add($name) }
                $names.Add('eventId')
                $pattern.CaptureNames = [string[]]$names.ToArray()
                $pattern.Usable = $true
            }
            'registry' {
                $key = ConvertTo-ITPatternRegex -Pattern ([string](Get-ITPropertyValue $definition 'key')) -Macros $macros
                $valueName = ConvertTo-ITPatternRegex -Pattern ([string](Get-ITPropertyValue $definition 'valueName')) -Macros $macros
                $valueRegex = ConvertTo-ITPatternRegex -Pattern ([string](Get-ITPropertyValue $definition 'valueRegex')) -Macros $macros
                if (-not $key -or (-not $valueName -and -not $pattern.ValueName)) { $problems.Add("Pattern '$id' needs a key and a value or valueName; it is not used."); continue }
                $names = [System.Collections.Generic.List[string]]::new()
                try {
                    foreach ($part in @($key, $valueName, $valueRegex)) {
                        if (-not $part) { continue }
                        $compiled = New-Object System.Text.RegularExpressions.Regex($part)
                        foreach ($name in $compiled.GetGroupNames()) { if ($name -notmatch '^\d+$' -and -not $names.Contains($name)) { $names.Add($name) } }
                    }
                }
                catch { $problems.Add("Pattern '$id' has a regex that does not compile: $(Format-ITFoundValue $_.Exception.GetBaseException().Message 300)"); continue }
                $names.Add('valueName')
                # Registry paths are not case-sensitive, and exports differ in case.
                $pattern.KeyRegex = '(?i)' + $key
                $pattern.ValueNameRegex = $(if ($valueName) { '(?i)' + $valueName })
                $pattern.ValueRegex = $valueRegex
                # Values are compared case-sensitively; '(?-i)' with -match, because 5.1 caches -match but not -cmatch.
                $pattern.MatchValueRegex = $(if ($valueRegex) { '(?-i)' + $valueRegex })
                $pattern.CaptureNames = [string[]]$names.ToArray()
                $pattern.Usable = $true
            }
            default {
                # reportingEvents and textLine: their sources are not read by this version (sourcesNotRead).
            }
        }
    }

    # Patterns that can match the same IME record: an anchored pattern can share a record with floating ones and with
    # anchored ones whose literal start is a prefix of its own; a floating one only with other floating ones (anchored
    # alternatives come first in Find-ITPatternMatch, so a floating one wins only when no anchored one matched).
    $imePatterns = @(foreach ($id in $patternOrder) { $p = $patterns[$id]; if ($p.Usable -and $p.Kind -eq 'ime') { $p } })
    foreach ($pattern in $imePatterns) {
        $overlaps = [System.Collections.Generic.List[object]]::new()
        foreach ($other in $imePatterns) {
            if ($other.Id -eq $pattern.Id) { continue }
            $shareSource = $false
            foreach ($source in $pattern.Source) { if ($other.Source -contains $source) { $shareSource = $true } }
            if (-not $shareSource) { continue }
            if ($null -eq $other.Head) { $overlaps.Add($other); continue }
            if ($null -eq $pattern.Head) { continue }
            if ($other.Head.StartsWith($pattern.Head, [System.StringComparison]::Ordinal) -or $pattern.Head.StartsWith($other.Head, [System.StringComparison]::Ordinal)) { $overlaps.Add($other) }
        }
        $pattern.Overlaps = $overlaps.ToArray()
    }

    $positions = New-Object System.Collections.Hashtable ($ordinal)
    $positionObject = Get-ITPropertyValue $Rules 'positions'
    if ($null -ne $positionObject) { foreach ($property in $positionObject.PSObject.Properties) { $positions[$property.Name] = [string]$property.Value } }
    $requires = New-Object System.Collections.Hashtable ($ordinal)
    $requiresObject = Get-ITPropertyValue $Rules 'requires'
    if ($null -ne $requiresObject) { foreach ($property in $requiresObject.PSObject.Properties) { $requires[$property.Name] = [string]$property.Value } }
    $knownChecks = 'beforeExecInvoked', 'afterExpect', 'afterExpectInstallCompleted', 'afterUpdateStart', 'afterUpdateRestart', 'webExceptionOnThread', 'reportSentOnThread', 'noEarlierProfileOk', 'valueSkipUserStatusPage', 'valuePageStatus'

    $flowRankKey = $null
    foreach ($sortKey in @(Get-ITPropertyList (Get-ITPropertyValue $IssueFlows 'selection') 'sortKeys')) { if ((Get-ITPropertyValue $sortKey 'key') -eq 'flowRank') { $flowRankKey = $sortKey; break } }
    $flowRank = @(Get-ITPropertyList $flowRankKey 'order')
    $flows = [System.Collections.Generic.List[object]]::new()
    $flowById = New-Object System.Collections.Hashtable ($ordinal)
    foreach ($definition in @(Get-ITPropertyList $IssueFlows 'flows')) {
        $flowId = [string](Get-ITPropertyValue $definition 'id')
        if (-not $flowId) { $problems.Add('IssueFlows.json has a flow without an id; it is not used.'); continue }
        $steps = [System.Collections.Generic.List[object]]::new()
        $stepIds = @(foreach ($step in @(Get-ITPropertyList $definition 'steps')) { [string](Get-ITPropertyValue $step 'id') })
        foreach ($stepDefinition in @(Get-ITPropertyList $definition 'steps')) {
            $stepId = [string](Get-ITPropertyValue $stepDefinition 'id')
            $stepRules = [System.Collections.Generic.List[object]]::new()
            $ruleIndex = 0
            foreach ($ruleDefinition in @(Get-ITPropertyList $stepDefinition 'rules')) {
                $ruleIndex++
                $where = "flow '$flowId' step '$stepId' rule $ruleIndex"
                $state = [string](Get-ITPropertyValue $ruleDefinition 'state')
                $patternId = [string](Get-ITPropertyValue $ruleDefinition 'pattern')
                $rule = [pscustomobject]@{
                    Flow      = $flowId
                    Step      = $stepId
                    Index     = $ruleIndex
                    State     = $state
                    PatternId = $patternId
                    Pattern   = $patterns[$patternId]
                    When      = @()
                    Position  = $null
                    Requires  = $null
                    Link      = [string](Get-ITPropertyValue $ruleDefinition 'link')
                    EndsFlow  = [string](Get-ITPropertyValue $ruleDefinition 'endsFlow')
                    DrawZone  = [string](Get-ITPropertyValue $ruleDefinition 'drawZone')
                    DrawZoneByCode = Get-ITPropertyValue $ruleDefinition 'drawZoneByCode'
                    Note      = [string](Get-ITPropertyValue $ruleDefinition 'note')
                    Usable    = $true
                }
                if (-not $stateIds.ContainsKey($state)) { $problems.Add("The $where sets the state '$(Format-ITFoundValue $state)', which is not defined; the rule is not used."); $rule.Usable = $false }
                if ($null -eq $rule.Pattern) { $problems.Add("The $where names the pattern '$(Format-ITFoundValue $patternId)', which is not defined; the rule is not used."); $rule.Usable = $false }
                if ($rule.EndsFlow -and $rule.EndsFlow -notin 'completed', 'notApplicable') { $problems.Add("The $where ends the flow as '$(Format-ITFoundValue $rule.EndsFlow)', which is not recognised; the rule is not used."); $rule.Usable = $false }
                $whenObject = Get-ITPropertyValue $ruleDefinition 'when'
                if ($null -ne $whenObject -and $rule.Usable) {
                    $conditions = [System.Collections.Generic.List[object]]::new()
                    foreach ($property in $whenObject.PSObject.Properties) {
                        if ($rule.Pattern.CaptureNames -notcontains $property.Name -and $rule.Pattern.Usable) {
                            $problems.Add("The $where tests '$($property.Name)', which pattern '$patternId' does not capture; the rule is not used.")
                            $rule.Usable = $false
                            continue
                        }
                        $text = [string]$property.Value
                        $tokens = @([regex]::Matches($text, '<(\w+)>') | ForEach-Object { $_.Groups[1].Value })
                        if ($tokens.Count -eq 0) {
                            try { $null = New-Object System.Text.RegularExpressions.Regex($text) }
                            catch { $problems.Add("The $where has a 'when' regex for '$($property.Name)' that does not compile; the rule is not used. $(Format-ITFoundValue $_.Exception.GetBaseException().Message 300)"); $rule.Usable = $false; continue }
                        }
                        $conditions.Add([pscustomobject]@{ Name = $property.Name; Regex = '(?-i)' + $text; Tokens = $tokens })
                    }
                    $rule.When = $conditions.ToArray()
                }
                $position = [string](Get-ITPropertyValue $ruleDefinition 'position')
                if ($position) {
                    $check = $positions[$position]
                    if (-not $check -or $knownChecks -notcontains $check) { $problems.Add("The $where has the position '$(Format-ITFoundValue $position 200)', which the engine has no check for; the rule is not used."); $rule.Usable = $false }
                    else { $rule.Position = $check }
                }
                $requirement = [string](Get-ITPropertyValue $ruleDefinition 'requires')
                if ($requirement) {
                    $check = $requires[$requirement]
                    if (-not $check -or $knownChecks -notcontains $check) { $problems.Add("The $where requires '$(Format-ITFoundValue $requirement 200)', which the engine has no check for; the rule is not used."); $rule.Usable = $false }
                    else { $rule.Requires = $check }
                }
                if ($rule.Usable) { $rule.Pattern.UsedBy.Add($rule) }
                $stepRules.Add($rule)
            }
            $implied = @(foreach ($name in @(Get-ITPropertyList $stepDefinition 'impliedBy')) {
                    if ($null -eq $name) { continue }
                    if ($stepIds -notcontains [string]$name) { $problems.Add("Step '$stepId' of flow '$flowId' is implied by '$(Format-ITFoundValue $name)', which is not a step of the flow; that implication is not used.") }
                    else { [string]$name }
                })
            $steps.Add([pscustomobject]@{
                    Id         = $stepId
                    Label      = [string](Get-ITPropertyValue $stepDefinition 'label')
                    Zone       = [string](Get-ITPropertyValue $stepDefinition 'zone')
                    Component  = [string](Get-ITPropertyValue $stepDefinition 'component')
                    Optional   = [bool](Get-ITPropertyValue $stepDefinition 'optional')
                    Repeatable = [bool](Get-ITPropertyValue $stepDefinition 'repeatable')
                    ImpliedBy  = [string[]]$implied
                    Rules      = $stepRules.ToArray()
                })
        }
        $variants = @(foreach ($variant in @(Get-ITPropertyList $definition 'variants')) {
                if ($null -eq $variant) { continue }
                [pscustomobject]@{
                    Id       = [string](Get-ITPropertyValue $variant 'id')
                    Title    = [string](Get-ITPropertyValue $variant 'title')
                    Evidence = [string[]]@(Get-ITPropertyList $variant 'evidence')
                    Steps    = [string[]]@(Get-ITPropertyList $variant 'steps')
                }
            })
        $rank = [array]::IndexOf([object[]]$flowRank, $flowId)
        if ($rank -lt 0) { $rank = $flowRank.Count }
        # Records that end an attempt (attempt.closes): a step still in progress before one of them did not run on.
        $closes = @(foreach ($name in @(Get-ITPropertyList (Get-ITPropertyValue $definition 'attempt') 'closes')) {
                if (-not $patterns.ContainsKey([string]$name)) { $problems.Add("The attempt of flow '$flowId' is closed by the pattern '$(Format-ITFoundValue $name)', which is not defined; it is not used.") }
                else { [string]$name }
            })
        $flow = [pscustomobject]@{
            Id       = $flowId
            Title    = [string](Get-ITPropertyValue $definition 'title')
            Drawable = [string](Get-ITPropertyValue $definition 'drawable')
            Rank     = $rank
            Steps    = $steps.ToArray()
            Variants = $variants
            Closes   = [string[]]$closes
            Presence = Get-ITPropertyValue $definition 'presence'
            Docs     = [string[]]@(Get-ITPropertyList $definition 'docs')
        }
        $flows.Add($flow)
        $flowById[$flowId] = $flow
    }
    foreach ($required in $RequiredFlow) {
        if (-not $flowById.ContainsKey($required)) { $problems.Add("IssueFlows.json has no flow '$required'; it is not assessed.") }
    }

    # Noise: patterns that never create a finding, and whose records are not used as evidence.
    $noise = New-Object System.Collections.Hashtable ($ordinal)
    foreach ($entry in @(Get-ITPropertyList $Rules 'noise')) {
        $patternId = [string](Get-ITPropertyValue $entry 'pattern')
        if (-not $patterns.ContainsKey($patternId)) { $problems.Add("AnalysisRules.json lists '$(Format-ITFoundValue $patternId)' as noise, but IssueFlows.json has no such pattern."); continue }
        $when = @()
        $whenObject = Get-ITPropertyValue $entry 'when'
        if ($null -ne $whenObject) { $when = @(foreach ($property in $whenObject.PSObject.Properties) { [pscustomobject]@{ Name = $property.Name; Regex = '(?-i)' + [string]$property.Value } }) }
        $noise[$patternId] = [pscustomobject]@{ Pattern = $patternId; Check = [string](Get-ITPropertyValue $entry 'check'); When = $when; Why = [string](Get-ITPropertyValue $entry 'why') }
    }
    # Every pattern the flow definitions call noise must be listed, so the two files cannot drift apart.
    $noiseText = [string](Get-ITPropertyValue (Get-ITPropertyValue $IssueFlows 'selection') 'noise')
    foreach ($match in [regex]::Matches($noiseText, '\b[a-z0-9]+(?:\.[a-z0-9]+)+\b')) {
        if ($patterns.ContainsKey($match.Value) -and -not $noise.ContainsKey($match.Value)) { $problems.Add("IssueFlows.json calls '$($match.Value)' noise, but AnalysisRules.json does not list it.") }
    }

    $knownValues = New-Object System.Collections.Hashtable ($ordinal)
    $knownObject = Get-ITPropertyValue $Rules 'knownValues'
    if ($null -ne $knownObject) {
        foreach ($property in $knownObject.PSObject.Properties) {
            $byCapture = @{}
            foreach ($capture in $property.Value.PSObject.Properties) {
                # An entry starting with ^ is a regular expression; one that does not compile is left out, so the
                # value it was meant to cover is reported as unrecognised instead of stopping the evaluation.
                $entries = [System.Collections.Generic.List[string]]::new()
                foreach ($entry in @($capture.Value)) {
                    $text = [string]$entry
                    if ($text.StartsWith('^')) {
                        try { $null = [regex]::new($text) }
                        catch { $problems.Add("The known value '$(Format-ITFoundValue $text)' of $($property.Name).$($capture.Name) in AnalysisRules.json is not a valid regular expression; it is not used. $($_.Exception.Message)"); continue }
                    }
                    $entries.Add($text)
                }
                $byCapture[$capture.Name] = $entries.ToArray()
            }
            $knownValues[$property.Name] = $byCapture
        }
    }

    $findingRules = New-Object System.Collections.Hashtable ($ordinal)
    foreach ($entry in @(Get-ITPropertyList $Rules 'findingRules')) {
        $id = [string](Get-ITPropertyValue $entry 'id')
        $severity = [string](Get-ITPropertyValue $entry 'severity')
        if ($severity -notin 'Critical', 'High', 'Medium', 'Low', 'Informational') { $problems.Add("Finding rule '$(Format-ITFoundValue $id)' has the severity '$(Format-ITFoundValue $severity)', which is not recognised; it is not used."); continue }
        $flowId = [string](Get-ITPropertyValue $entry 'flow')
        if ($flowId -and -not $flowById.ContainsKey($flowId)) { $problems.Add("Finding rule '$id' names the flow '$(Format-ITFoundValue $flowId)', which is not defined; it is not used."); continue }
        $findingRules[$id] = $entry
    }
    # A rule that stands in for a general one when the step has one of its codes: 'IME-001|429' gives 'IME-002'.
    $ruleByCode = New-Object System.Collections.Hashtable ($ordinal)
    foreach ($entry in @(Get-ITPropertyList $Rules 'findingRules')) {
        $id = [string](Get-ITPropertyValue $entry 'id')
        $general = [string](Get-ITPropertyValue $entry 'insteadOf')
        if (-not $general -or $findingRules[$id] -ne $entry) { continue }
        if (-not $findingRules.ContainsKey($general) -or [string](Get-ITPropertyValue $findingRules[$general] 'flow') -ne [string](Get-ITPropertyValue $entry 'flow')) { $problems.Add("Finding rule '$(Format-ITFoundValue $id)' stands in for '$(Format-ITFoundValue $general)', which is not a usable rule of the same flow; it is not used."); continue }
        $codeTexts = @(foreach ($code in @(Get-ITPropertyList $entry 'codes')) { if ([string]$code -match '^(?:\d+|0x[0-9A-Fa-f]+)$') { ([string]$code).ToLowerInvariant() } else { $problems.Add("Finding rule '$(Format-ITFoundValue $id)' has the code '$(Format-ITFoundValue $code)', which is not a number; it is not used.") } })
        if ($codeTexts.Count -eq 0) { $problems.Add("Finding rule '$(Format-ITFoundValue $id)' stands in for '$general' but has no code; it is not used."); continue }
        foreach ($code in $codeTexts) {
            if ($ruleByCode.ContainsKey("$general|$code")) { $problems.Add("Finding rules '$($ruleByCode["$general|$code"])' and '$(Format-ITFoundValue $id)' both stand in for '$general' for the code $code; the first is used."); continue }
            $ruleByCode["$general|$code"] = $id
        }
    }

    $modes = New-Object System.Collections.Hashtable ([System.StringComparer]::OrdinalIgnoreCase)
    $modesObject = Get-ITPropertyValue $Rules 'modes'
    if ($null -ne $modesObject) {
        foreach ($property in $modesObject.PSObject.Properties) {
            $modes[$property.Name] = [string[]]@(foreach ($flowId in @($property.Value)) {
                    if ($flowById.ContainsKey([string]$flowId)) { [string]$flowId } else { $problems.Add("Mode '$($property.Name)' names the flow '$(Format-ITFoundValue $flowId)', which is not defined.") }
                })
        }
    }
    if (-not $modes.ContainsKey('All')) { $problems.Add("AnalysisRules.json has no mode 'All'.") }

    $outcomes = New-Object System.Collections.Hashtable ($ordinal)
    $outcomesObject = Get-ITPropertyValue $Rules 'outcomes'
    if ($null -ne $outcomesObject) {
        foreach ($property in $outcomesObject.PSObject.Properties) {
            if ($property.Name -eq 'note') { continue }
            $flow = $flowById[$property.Name]
            if ($null -eq $flow) { $problems.Add("AnalysisRules.json defines outcomes for the flow '$(Format-ITFoundValue $property.Name)', which is not defined."); continue }
            $outcomeSteps = [string[]]@(Get-ITPropertyList $property.Value 'steps')
            $statusSteps = [string[]]@(Get-ITPropertyList $property.Value 'statusSteps')
            foreach ($stepId in @($outcomeSteps) + @($statusSteps)) { if (@($flow.Steps | Where-Object { $_.Id -eq $stepId }).Count -eq 0) { $problems.Add("The outcome of flow '$($property.Name)' names the step '$(Format-ITFoundValue $stepId)', which the flow does not have.") } }
            $outcomes[$property.Name] = [pscustomobject]@{
                Steps          = $outcomeSteps
                StatusSteps    = $statusSteps
                Completed      = [string](Get-ITPropertyValue $property.Value 'completed')
                EndedCompleted = [string](Get-ITPropertyValue $property.Value 'endedCompleted')
            }
        }
    }
    foreach ($flow in $flows) { if (-not $outcomes.ContainsKey($flow.Id)) { $problems.Add("AnalysisRules.json defines no outcome for the flow '$($flow.Id)'; its instances get no outcome.") } }

    $loops = Get-ITPropertyValue $IssueFlows 'loops'
    [pscustomobject]@{
        PSTypeName           = 'IntuneTroubleshooter.AnalysisKnowledge'
        IssueFlowsVersion    = $flowsVersion
        IssueFlowsStatus     = [string](Get-ITPropertyValue $IssueFlows 'status')
        RulesVersion         = [string](Get-ITPropertyValue $Rules 'version')
        ResultSchemaVersion  = [string](Get-ITPropertyValue $Rules 'resultSchemaVersion')
        Patterns             = $patterns
        PatternOrder         = [string[]]$patternOrder.ToArray()
        Flows                = $flows.ToArray()
        FlowById             = $flowById
        Noise                = $noise
        KnownValues          = $knownValues
        FindingRules         = $findingRules
        RuleByCode           = $ruleByCode
        Outcomes             = $outcomes
        Codes                = Get-ITPropertyValue (Get-ITPropertyValue $Rules 'codes') 'values'
        EnforcementStates    = Get-ITPropertyValue (Get-ITPropertyValue $Rules 'enforcementStates') 'values'
        References           = Get-ITPropertyValue $Rules 'references'
        FurtherChecks        = Get-ITPropertyValue $Rules 'furtherChecks'
        TimeRules            = Get-ITPropertyValue $Rules 'timeRules'
        CauseRules           = @(Get-ITPropertyList (Get-ITPropertyValue $Rules 'causeRules') 'rules')
        Modes                = $modes
        NotAssessed          = @(Get-ITPropertyList $Rules 'notAssessed')
        Purpose              = Get-ITPropertyValue $Rules 'purpose'
        Limits               = Get-ITPropertyValue $Rules 'limits'
        SourcesNotRead       = $notRead
        Zones                = @(Get-ITPropertyList $IssueFlows 'zones')
        States               = @(Get-ITPropertyList $IssueFlows 'states')
        LinkConfidence       = Get-ITPropertyValue $IssueFlows 'linkConfidence'
        Selection            = Get-ITPropertyValue $IssueFlows 'selection'
        LoopMinimum          = [int](Get-ITPropertyValue $loops 'minimum')
        ExpectedCadence      = Get-ITPropertyValue $loops 'expectedCadence'
        Traps                = @(Get-ITPropertyList $IssueFlows 'traps')
        Problems             = [string[]]$problems.ToArray()
    }
}
