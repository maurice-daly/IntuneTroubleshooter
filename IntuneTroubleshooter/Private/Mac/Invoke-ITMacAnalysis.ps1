# The areas of the fact set that a Mac cannot have, and those a Mac has but this module version does not read yet
# (docs/MACOS-REPORT-PARITY.md, "What the result needs"). The report page leaves the first out without a word, and says
# of the second that they are not read yet, so neither is taken for "nothing found" or for a result that is too old.
$script:ITMacNotApplicable = 'Services', 'Autopilot', 'StateHistory', 'DeliveryOptimization', 'Entra', 'BitLocker'
$script:ITMacNotRead = @()
# The areas only some flows need, for a run limited to some modes: an area is made when one of its flows is followed, as
# $script:ITFactAreaFlow is for Windows. The areas not named here (device, collection, network) are part of every report.
$script:ITMacFactAreaFlow = @{
    Settings            = @('macCompliance')
    Identity            = 'macSetup', 'macMdmCheckIn', 'macAgentCheckIn'
    LocalIdentity       = 'macSetup', 'macMdmCheckIn', 'macAgentCheckIn'
    LocalAdministrators = 'macSetup', 'macMdmCheckIn', 'macAgentCheckIn'
    Agent               = @('macAgentCheckIn')
    Security            = @('macCompliance')
    Setup               = @('macSetup')
    Updates             = @('macUpdate')
    AppUpdates          = @('macAppUpdate')
}
# Two modes are named after things only Windows has. On a Mac they are the modes that say the same without that name
# (owner decision, 27 December 2026: docs/MACOS-REPORT-PARITY.md, "Modes").
$script:ITMacModeName = @{ IME = 'Agent'; Autopilot = 'Setup' }

function Get-ITMacFactSet {
    <#
    .SYNOPSIS
        All the facts made from a Mac session, as one object of the same shape as the Windows fact set (Get-ITFactSet).
    .DESCRIPTION
        Made today: Device and Collection (Get-ITMacDeviceFact), Network (Get-ITMacNetworkFact) and Settings
        (Get-ITMacSettingFact), each in its own try/catch so one that fails does not stop the others. Every other area is null. NotApplicable names the areas a
        Mac cannot have, and NotRead those this module version does not read from a Mac yet.

        With -Flow, an area that none of those flows needs ($script:ITMacFactAreaFlow) is not made: it is null, its name is in LeftOut, and
        LeftOutText names what was left out in words. An area that is made can need one that is left out (updates need the settings): that
        one is then read for it alone, and stays out of the facts with its findings. What could not be read of it is still a problem.
    .PARAMETER Flow
        The flows the run follows (the chosen modes' flows). Without it every area is made.
    .OUTPUTS
        IntuneTroubleshooter.FactSet.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', 'Session', Justification = 'Used inside the area script blocks, which the rule does not follow.')]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', 'LapsAccount', Justification = 'Used inside an area script block, which the rule does not follow.')]
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Session, [AllowNull()][AllowEmptyString()][string] $LapsAccount, [AllowEmptyCollection()][string[]] $Flow)
    $problems = New-Object 'System.Collections.Generic.List[object]'
    $timings = [ordered]@{}
    $clock = [System.Diagnostics.Stopwatch]::StartNew()
    $labels = @{ NetworkInput = 'the network services (system_profiler)'; Device = 'device and collection'; Network = 'network services and the endpoint test'; Settings = 'settings in the installed profiles'; Identity = 'enrollment, Platform SSO and certificates'; Administrators = 'local administrators'; Agent = 'whether the Intune agent runs'; Security = 'FileVault and the protection of macOS'; Setup = 'enrollment and setup, and the profiles the Mac refused'; Updates = 'updates of macOS'; AppUpdates = 'Microsoft apps and their updates' }
    # The same in the words of what a mode leaves out, where one area of the facts is not one step of the reading.
    $words = @{ Settings = $labels.Settings; Identity = 'enrollment and Platform SSO'; LocalIdentity = 'certificates'; LocalAdministrators = $labels.Administrators; Agent = $labels.Agent; Security = $labels.Security; Setup = $labels.Setup; Updates = $labels.Updates; AppUpdates = $labels.AppUpdates }
    $leftOut = New-Object 'System.Collections.Generic.List[string]'
    foreach ($name in 'Settings', 'Identity', 'LocalIdentity', 'LocalAdministrators', 'Agent', 'Security', 'Setup', 'Updates', 'AppUpdates') {
        if ($PSBoundParameters.ContainsKey('Flow') -and @($script:ITMacFactAreaFlow[$name] | Where-Object { $Flow -contains $_ }).Count -eq 0) { $leftOut.Add($name) }
    }
    $made = { param([string[]] $Name) foreach ($one in $Name) { if (-not $leftOut.Contains($one)) { return $true } }; $false }
    $area = {
        # -AsInput: read for another area only, so its own remarks (a value not recognised) stay out with it.
        param([string] $Name, [scriptblock] $Block, [switch] $AsInput)
        $started = $clock.ElapsedMilliseconds
        Write-ITStatus "  Facts: $($labels[$Name])."
        $value = $null
        try { $value = & $Block }
        catch { Add-ITFactProblem -List $problems -Area $Name -Source $Name -Message "The $Name facts could not be made: $(Get-ITErrorText $_)" }
        $timings[$Name] = $clock.ElapsedMilliseconds - $started
        if ($null -ne $value -and $value.PSObject.Properties['Problems']) { foreach ($problem in $value.Problems) { if (-not $AsInput -or $problem.Kind -ne 'Unrecognised') { $problems.Add($problem) } } }
        , $value
    }
    $networkInput = & $area 'NetworkInput' { Read-ITMacNetworkInput -Session $Session }
    if ($null -eq $networkInput) { $networkInput = [pscustomobject]@{ Path = "$($Session.MacPrefix)commands/network.json"; Present = $false; Recognised = $false; Reason = 'The network services could not be read.'; Adapters = @(); Problems = @() } }
    $device = & $area 'Device' { Get-ITMacDeviceFact -Session $Session -Network $networkInput }
    $network = & $area 'Network' { Get-ITMacNetworkFact -Session $Session -Network $networkInput }
    # What the areas read from: the settings and the identity, also when the facts leave them out.
    $settingsInput = $null
    $identityInput = $null
    $localIdentity = $null
    if (& $made 'Settings', 'Identity', 'LocalIdentity', 'LocalAdministrators', 'Security', 'Updates', 'AppUpdates') {
        $settingsInput = & $area 'Settings' { Get-ITMacSettingFact -Session $Session } -AsInput:(-not (& $made 'Settings'))
    }
    $findings = New-Object 'System.Collections.Generic.List[object]'
    if (& $made 'Identity', 'LocalIdentity', 'LocalAdministrators', 'Security') {
        $asInput = -not (& $made 'Identity', 'LocalIdentity')
        $both = & $area 'Identity' { Get-ITMacIdentityFact -Session $Session -Device $(if ($null -ne $device) { $device.Device }) -Settings $settingsInput } -AsInput:$asInput
        if ($null -ne $both) {
            $identityInput = $both.Identity
            $localIdentity = $both.LocalIdentity
            foreach ($problem in @($identityInput.Problems) + @($localIdentity.Problems)) { if (-not $asInput -or $problem.Kind -ne 'Unrecognised') { $problems.Add($problem) } }
        }
    }
    $settings = $(if (& $made 'Settings') { $settingsInput })
    $identity = $(if (& $made 'Identity') { $identityInput })
    if (-not (& $made 'LocalIdentity')) { $localIdentity = $null }
    $security = $null; $administrators = $null; $agent = $null; $setup = $null; $updates = $null; $appUpdates = $null
    if (& $made 'Security') { $security = & $area 'Security' { Get-ITMacSecurityFact -Session $Session -Settings $settingsInput -Identity $identityInput -Device $(if ($null -ne $device) { $device.Device }) } }
    if (& $made 'LocalAdministrators') { $administrators = & $area 'Administrators' { Get-ITMacAdministratorFact -Session $Session -Identity $identityInput -Device $(if ($null -ne $device) { $device.Device }) -LapsAccount $LapsAccount } }
    if (& $made 'Agent') { $agent = & $area 'Agent' { Get-ITMacAgentFact -Session $Session } }
    if (& $made 'Setup') { $setup = & $area 'Setup' { Get-ITMacSetupFact -Session $Session } }
    if (& $made 'Updates') { $updates = & $area 'Updates' { Get-ITMacUpdateFact -Session $Session -Settings $settingsInput } }
    if (& $made 'AppUpdates') { $appUpdates = & $area 'AppUpdates' { Get-ITMacAppUpdateFact -Session $Session -Settings $settingsInput } }
    foreach ($part in $network, $settings, $identity, $localIdentity, $security, $administrators, $agent, $setup, $updates) { if ($null -ne $part -and $part.PSObject.Properties['Findings']) { foreach ($finding in $part.Findings) { $findings.Add($finding) } } }
    # Expected when a data file cannot be read: the facts made from it have reported that already, with the reason
    # (a problem of their area above), so here only its version is left unknown.
    $versions = [ordered]@{}
    foreach ($name in 'NetworkMac', 'Network', 'SettingsMac', 'IdentityMac', 'SsoErrorsMac', 'SecurityMac', 'AdministratorsMac', 'AgentMac', 'SetupMac', 'UpdatesMac', 'AppUpdatesMac') {
        $versions[$name] = $(try { (Get-ITFactCatalog -Name $name).version } catch { $null })
    }
    [pscustomobject]@{
        PSTypeName    = 'IntuneTroubleshooter.FactSet'
        SchemaVersion = 1
        DataVersions  = [pscustomobject]$versions
        Device        = $(if ($null -ne $device) { $device.Device })
        Collection    = $(if ($null -ne $device) { $device.Collection })
        Settings      = $settings
        Services      = $null
        Network       = $network
        Autopilot     = $null
        StateHistory  = $null
        DeliveryOptimization = $null
        Entra         = $null
        BitLocker     = $null
        Identity      = $identity
        LocalAdministrators = $administrators
        LocalIdentity = $localIdentity
        Agent         = $agent
        Security      = $security
        Setup         = $setup
        Updates       = $updates
        AppUpdates    = $appUpdates
        Findings      = $findings.ToArray()
        Problems      = $problems.ToArray()
        Notes         = [string[]]@()
        LeftOut       = [string[]]$leftOut.ToArray()
        LeftOutText   = ((@(foreach ($name in $leftOut) { $words[$name] })) -join '; ')
        NotApplicable = [string[]]$script:ITMacNotApplicable
        NotRead       = [string[]]$script:ITMacNotRead
        Timings       = [pscustomobject]$timings
    }
}

function Get-ITMacSourceCoverage {
    <#
    .SYNOPSIS
        The coverage of every source a pattern of the Mac data reads (the agent logs, the records about updates), as Coverage.Sources holds it, with
        the flows each source serves. A status that cannot be read is a limit, and the source is shown as absent.
    .OUTPUTS
        An object with List (the entries, by name) and ByName (name -> entry).
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseLiteralInitializerForHashtable', '', Justification = 'Source names are compared without regard to case on purpose, with an explicit comparer.')]
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Session, [Parameter(Mandatory)] $Knowledge, [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[string]] $Limits)
    $byName = New-Object System.Collections.Hashtable ([System.StringComparer]::OrdinalIgnoreCase)
    $names = [System.Collections.Generic.List[string]]::new()
    foreach ($id in $Knowledge.PatternOrder) { foreach ($name in $Knowledge.Patterns[$id].Source) { if ($name -and -not $names.Contains($name)) { $names.Add($name) } } }
    $ordered = $names.ToArray()
    [Array]::Sort($ordered, [System.StringComparer]::Ordinal)
    $list = @(foreach ($name in $ordered) {
            $status = $null
            try { foreach ($found in @(Get-ITSourceStatus -Session $Session -Name $name)) { $status = $found; break } }
            catch { $Limits.Add("The status of $name could not be read: $(Format-ITFoundValue $_.Exception.GetBaseException().Message 200)") }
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
            $byName[$name] = $entry
            $entry
        })
    foreach ($flow in $Knowledge.Flows) {
        foreach ($step in $flow.Steps) {
            foreach ($rule in $step.Rules) {
                if ($null -eq $rule.Pattern) { continue }
                foreach ($name in $rule.Pattern.Source) {
                    $entry = $byName[$name]
                    if ($null -ne $entry -and $entry.Flows -notcontains $flow.Id) { $entry.Flows = [string[]]@($entry.Flows + $flow.Id) }
                }
            }
        }
    }
    [pscustomobject]@{ List = $list; ByName = $byName }
}

function Invoke-ITMacAnalysis {
    <#
    .SYNOPSIS
        Analyses an open session of a Mac package and returns the analysis result (IntuneTroubleshooter.AnalysisResult),
        with Platform 'macOS'.
    .DESCRIPTION
        The result has the shape of a Windows result, so the JSON writer, the report writer and the report page read
        both. What this module version reads from a Mac: the records of its setup, the agent log, the check-ins with the MDM
        server, what the Mac holds of compliance and the records of updates of macOS and of Microsoft apps, through the flows of Data/IssueFlowsMac.json, and the facts (device,
        collection, network, settings, identity, security, local administrators, the agent, setup, updates). Nothing from the package is run.

        The flows are followed by the same engine as on Windows (Find-ITPatternMatch, Complete-ITFlowInstance,
        Get-ITInstanceFinding), with the Mac data (Get-ITMacAnalysisKnowledge) and the Mac keyers (Get-ITMacAppInstance,
        Get-ITMacScriptInstance, Get-ITMacCheckInInstance, Get-ITMacUpdateInstance, Get-ITMacAppUpdateInstance). Every stage is isolated, as in Invoke-ITAnalysis: Mac data
        that cannot be read, an agent log that cannot be read, a flow that cannot be followed or evaluated and a finding
        that cannot be made are each a limit (and the flow is Assessed false in Coverage.Flows), and the rest of the
        result is still made.

        The fact findings join Findings with a state through the same function as on Windows (Merge-ITFactFinding), and
        the main issue is chosen by the same rules (Select-ITMainIssue), with the Mac data's order of flows.

        -Mode limits the result as it does for a Windows package: only the flows of the chosen modes (AnalysisRulesMac.json,
        modes) are followed, only the facts those flows need are made (Get-ITMacFactSet -Flow), and Limits names what was
        left out. IME and Autopilot are read as Agent and Setup, the names of the same things on a Mac, and the result has
        those names. Every log is still read, as on Windows. The apps are followed for the setup when it is in the mode and they are not,
        because how long the setup took counts them; they are then in no other part of the result. When the Mac data
        cannot be read, or has no such mode, the package is read in full and Limits says so.

        -Knowledge is the Windows data (the names of the modes and the result's schema version); -MacKnowledge is the Mac
        data (tests pass altered ones). -LapsAccount is the name given with -MacLapsAccount (Get-ITMacAdministratorFact).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] $Session,
        [ValidateNotNullOrEmpty()][string[]] $Mode = 'All',
        $Knowledge,
        $MacKnowledge,
        [AllowNull()][AllowEmptyString()][string] $LapsAccount
    )
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $startedUtc = [datetime]::UtcNow
    if ($null -eq $Knowledge) { $Knowledge = Get-ITAnalysisKnowledge }
    $limits = [System.Collections.Generic.List[string]]::new()
    $timings = [ordered]@{}
    $chosen = Resolve-ITAnalysisMode -Mode $Mode -Names ([string[]]@($Knowledge.Modes.Keys))
    if ($null -ne $chosen.Unknown) { throw "The mode '$($chosen.Unknown)' is not defined in AnalysisRules.json (modes: $(@($Knowledge.Modes.Keys | Sort-Object) -join ', '))." }

    # The Mac data. Without it no flow is followed, and the facts are still read.
    $flowsOff = $null
    # Why the flows of the agent alone are not followed: updates of macOS come from other records.
    $agentOff = $null
    if ($null -eq $MacKnowledge) {
        try { $MacKnowledge = Get-ITMacAnalysisKnowledge }
        catch { $flowsOff = "The flows of a Mac (apps, scripts, the agent's check-in) are not followed, so this report has no findings about them: $(Format-ITFoundValue $_.Exception.GetBaseException().Message 300)" }
    }
    if ($null -ne $flowsOff) { $limits.Add($flowsOff) }
    else { foreach ($problem in $MacKnowledge.Problems) { $limits.Add("Analysis data: $problem") } }
    # What the selection, the timeline and the views read their rules from: the Mac data, or the Windows data without it.
    $ruleSet = $(if ($null -ne $MacKnowledge) { $MacKnowledge } else { $Knowledge })
    # The flows of the chosen modes; null is every flow.
    $modeText = 'All'
    $flowIds = $null
    if ($chosen.Text -cne 'All') {
        if ($null -eq $MacKnowledge) { $limits.Add("The mode $($chosen.Text) was asked for. Which parts of a Mac belong to it is in the data that could not be read, so nothing was left out for it.") }
        else {
            $macNames = [string[]]@($MacKnowledge.Modes.Keys)
            $macChosen = Resolve-ITAnalysisMode -Names $macNames -Mode ([string[]]@(foreach ($name in $chosen.Names) { if ($script:ITMacModeName.ContainsKey($name)) { $script:ITMacModeName[$name] } else { $name } }))
            $ofMode = [string[]]@(@(foreach ($name in $macChosen.Names) { $MacKnowledge.Modes[$name] }) | Where-Object { $_ } | Select-Object -Unique)
            if ($null -ne $macChosen.Unknown -or $ofMode.Count -eq 0) { $limits.Add("The mode $($chosen.Text) was asked for, and AnalysisRulesMac.json does not say what belongs to $(if ($null -ne $macChosen.Unknown) { "'$($macChosen.Unknown)'" } else { 'it' }) on a Mac, so this package was read in full.") }
            else { $flowIds = $ofMode; $modeText = $macChosen.Text }
        }
    }
    # How long the setup took counts the assigned apps, so they are followed for it also when the mode leaves them out.
    $forSetup = $null -ne $flowIds -and $flowIds -contains 'macSetup' -and $flowIds -notcontains 'macApp'
    if ($null -eq $flowIds -or @($script:ITMacFactAreaFlow.Settings | Where-Object { $flowIds -contains $_ }).Count) { $limits.Add('The settings of a Mac are those in the profiles installed on it. A profile that is installed is not proof that each setting took effect, and a policy that was assigned and never arrived leaves nothing to show.') }

    Write-ITStatus 'Analysis 1 of 5: reading the agent log and matching the flow patterns.' -Kind Phase
    $index = [pscustomobject]@{ Matches = @{}; Noise = @{}; SourcesRead = [string[]]@(); SourceErrors = @(); Unrecognised = [System.Collections.Generic.List[object]]::new(); Timings = [ordered]@{} }
    $timeMode = $null
    $sourceCoverage = @()
    $coverage = @{}
    $flowErrors = @{}
    if ($null -ne $MacKnowledge) {
        try {
            $registered = Register-ITMacAgentSource -Session $Session
            $timeMode = $registered.TimeMode
        }
        catch {
            $agentOff = "The agent logs could not be read, so the flows of a Mac (apps, scripts, the agent's check-in) are not followed: $(Format-ITFoundValue $_.Exception.GetBaseException().Message 300) ($(Get-ITErrorWhere -ErrorRecord $_))"
            $limits.Add($agentOff)
        }
        # The records of the setup are other files, so the other flows do without them when they cannot be read.
        try { $null = Register-ITMacSetupSource -Session $Session }
        catch { $flowErrors['macSetup'] = "The records of the enrollment and setup could not be read, so that flow is not followed: $(Format-ITFoundValue $_.Exception.GetBaseException().Message 300) ($(Get-ITErrorWhere -ErrorRecord $_))"; $limits.Add($flowErrors['macSetup']) }
        # The check-ins with the MDM server and what Company Portal showed are other files, so the other flows do without them.
        try { $null = Register-ITMacMdmCheckInSource -Session $Session -Knowledge $MacKnowledge }
        catch { $flowErrors['macMdmCheckIn'] = "The check-ins with the MDM server could not be read, so they are not followed: $(Format-ITFoundValue $_.Exception.GetBaseException().Message 300) ($(Get-ITErrorWhere -ErrorRecord $_))"; $limits.Add($flowErrors['macMdmCheckIn']) }
        try { $null = Register-ITMacComplianceSource -Session $Session }
        catch { $flowErrors['macCompliance'] = "What Company Portal showed about the Mac could not be read, so compliance is not followed: $(Format-ITFoundValue $_.Exception.GetBaseException().Message 300) ($(Get-ITErrorWhere -ErrorRecord $_))"; $limits.Add($flowErrors['macCompliance']) }
        # The records about updates have nothing to do with the agent's log: a fault in one never stops the other.
        try { $null = Register-ITMacUpdateSource -Session $Session }
        catch { $flowErrors['macUpdate'] = "The records about updates of macOS could not be read: $(Format-ITFoundValue $_.Exception.GetBaseException().Message 300) ($(Get-ITErrorWhere -ErrorRecord $_))"; $limits.Add($flowErrors['macUpdate']) }
        try { $null = Register-ITMacAppUpdateSource -Session $Session }
        catch { $flowErrors['macAppUpdate'] = "The records about updates of Microsoft apps could not be read: $(Format-ITFoundValue $_.Exception.GetBaseException().Message 300) ($(Get-ITErrorWhere -ErrorRecord $_))"; $limits.Add($flowErrors['macAppUpdate']) }
        if ($null -eq $flowsOff) {
            try {
                $only = @{}
                if ($null -ne $agentOff) { $only['Sources'] = [string[]]@(foreach ($id in $MacKnowledge.PatternOrder) { foreach ($name in $MacKnowledge.Patterns[$id].Source) { if ($name -notlike 'Agent:*') { $name } } }) | Select-Object -Unique }
                $index = Find-ITPatternMatch -Session $Session -Knowledge $MacKnowledge @only
                foreach ($name in @($index.Timings.Keys)) { $timings[$name] = $index.Timings[$name] }
                foreach ($text in $index.SourceErrors) { $limits.Add($text) }
            }
            catch {
                $flowsOff = "The agent log could not be matched against the flow patterns, so the flows of a Mac are not followed: $(Format-ITFoundValue $_.Exception.GetBaseException().Message 300) ($(Get-ITErrorWhere -ErrorRecord $_))"
                $limits.Add($flowsOff)
            }
            try {
                $covered = Get-ITMacSourceCoverage -Session $Session -Knowledge $MacKnowledge -Limits $limits
                $sourceCoverage = @($covered.List)
                $coverage = $covered.ByName
            }
            catch { $limits.Add("Which agent logs the package holds could not be worked out: $(Format-ITFoundValue $_.Exception.GetBaseException().Message 300) ($(Get-ITErrorWhere -ErrorRecord $_))") }
        }
        # Whether the log's times are local or UTC: said when the package cannot tell, or leaves it open.
        if ($null -ne $timeMode -and (-not $timeMode.Settled -or $timeMode.Mode -eq 'Unknown') -and @($sourceCoverage | Where-Object { $_.Present -and $_.Name -like 'Agent:*' }).Count -gt 0) { $limits.Add([string]$timeMode.Why) }
    }
    $timings['MatchMs'] = $clock.ElapsedMilliseconds

    # The end of the evidence: the collection time when known, else the latest record of an agent log.
    $evidenceEnd = $null
    if ($Session.CollectedAtUtc -is [datetime]) { $evidenceEnd = $Session.CollectedAtUtc }
    else { foreach ($entry in $sourceCoverage) { if ($entry.Present -and $entry.Name -like 'Agent:*' -and $entry.LastUtc -is [datetime] -and ($null -eq $evidenceEnd -or $entry.LastUtc -gt $evidenceEnd)) { $evidenceEnd = $entry.LastUtc } } }
    $context = [pscustomobject]@{
        Knowledge       = $ruleSet
        Index           = $index
        Coverage        = $coverage
        Limits          = $limits
        Stats           = @{}
        FailurePatterns = @{}
        EvidenceEndUtc  = $evidenceEnd
    }

    # Instances per flow, each flow isolated.
    Write-ITStatus "Analysis 2 of 5: following each flow (enrollment and setup, MDM check-ins, compliance, the agent's check-in, apps, shell scripts, updates of macOS and of Microsoft apps)." -Kind Phase
    $instancesByFlow = [ordered]@{}
    $macFlows = @(if ($null -ne $MacKnowledge) { $MacKnowledge.Flows })
    foreach ($flow in $macFlows) {
        $flowId = [string]$flow.Id
        $flowTitle = $(if ($flow.Title) { [string]$flow.Title } else { $flowId })
        if ($null -ne $flowIds -and $flowIds -notcontains $flowId -and -not ($forSetup -and $flowId -eq 'macApp')) { continue }
        if ($null -ne $flowsOff) { $flowErrors[$flowId] = $flowsOff; $instancesByFlow[$flowId] = @(); continue }
        if ($null -ne $agentOff -and $flowId -in 'macAgentCheckIn', 'macApp', 'macScript') { $flowErrors[$flowId] = $agentOff; $instancesByFlow[$flowId] = @(); continue }
        if ($flowErrors.ContainsKey($flowId)) { $instancesByFlow[$flowId] = @(); continue }
        $keyClock = [Diagnostics.Stopwatch]::StartNew()
        try {
            $found = switch ($flowId) {
                'macSetup' { Get-ITMacSetupInstance -Context $context -Session $Session }
                'macAgentCheckIn' { Get-ITMacCheckInInstance -Context $context }
                'macApp' { Get-ITMacAppInstance -Context $context }
                'macScript' { Get-ITMacScriptInstance -Context $context }
                'macMdmCheckIn' { Get-ITMacMdmCheckInInstance -Context $context -Session $Session }
                'macCompliance' { Get-ITMacComplianceInstance -Context $context -Session $Session }
                'macUpdate' { Get-ITMacUpdateInstance -Context $context }
                'macAppUpdate' { Get-ITMacAppUpdateInstance -Context $context }
                default { $limits.Add("The flow '$flowId' has no keyer in this module version; it is not assessed."); $flowErrors[$flowId] = 'No keyer in this module version.' }
            }
            $instancesByFlow[$flowId] = @($found | Where-Object { $null -ne $_ })
        }
        catch {
            $message = "The flow '$flowId' could not be followed: $(Format-ITFoundValue $_.Exception.GetBaseException().Message 300) ($(Get-ITErrorWhere -ErrorRecord $_))"
            $limits.Add($message)
            $flowErrors[$flowId] = $message
            $instancesByFlow[$flowId] = @()
        }
        $timings["Instances.$flowId"] = $keyClock.ElapsedMilliseconds
        if ($flowErrors.ContainsKey($flowId)) { Write-ITStatus "  ${flowTitle}: not followed (see Limits in the result)." -Kind Warning }
        else { Write-ITStatus "  ${flowTitle}: $($instancesByFlow[$flowId].Count) found ($(Format-ITStatusSeconds $keyClock.ElapsedMilliseconds))." }
    }
    $timings['InstancesMs'] = $clock.ElapsedMilliseconds

    $instanceCount = 0
    foreach ($flowId in @($instancesByFlow.Keys)) { $instanceCount += $instancesByFlow[$flowId].Count }
    Write-ITStatus "Analysis 3 of 5: working out the outcome and failing step of $instanceCount apps, scripts, check-ins and updates." -Kind Phase
    foreach ($flowId in @($instancesByFlow.Keys)) {
        if ($flowErrors.ContainsKey($flowId)) { continue }
        $flowClock = [Diagnostics.Stopwatch]::StartNew()
        try {
            foreach ($instance in $instancesByFlow[$flowId]) {
                if ($instance.Attempts.Count -eq 0) { continue }
                Complete-ITFlowInstance -Instance $instance -Context $context
                if ($null -eq $flowIds -or $flowIds -contains $flowId) { foreach ($entry in $instance.Unrecognised) { $index.Unrecognised.Add($entry) } }
            }
            if ($flowId -eq 'macUpdate') { Set-ITMacUpdateStanding -Instances $instancesByFlow[$flowId] -Session $Session }
            elseif ($flowId -eq 'macAppUpdate') { Set-ITMacAppUpdateStanding -Instances $instancesByFlow[$flowId] -Session $Session }
        }
        catch {
            $message = "The flow '$flowId' could not be evaluated: $(Format-ITFoundValue $_.Exception.GetBaseException().Message 300) ($(Get-ITErrorWhere -ErrorRecord $_))"
            $limits.Add($message)
            $flowErrors[$flowId] = $message
        }
        $timings["Evaluate.$flowId"] = $flowClock.ElapsedMilliseconds
    }
    # Values in the agent's records that the Mac data does not know, where no step rule looks at them.
    if ($null -eq $flowsOff -and $null -ne $index) {
        try { foreach ($entry in @(Get-ITMacUnrecognisedValue -Context $context)) { if ($null -ne $entry -and ($null -eq $flowIds -or $flowIds -contains $entry.Flow)) { $index.Unrecognised.Add($entry) } } }
        catch { $limits.Add("The values in the agent log could not be compared with those the module knows: $(Format-ITFoundValue $_.Exception.GetBaseException().Message 300) ($(Get-ITErrorWhere -ErrorRecord $_))") }
    }
    # The apps of the setup, kept for its facts; when the mode has no apps they go no further than that.
    $setupApps = [object[]]@($instancesByFlow['macApp'] | Where-Object { $null -ne $_ })
    if ($forSetup) { $instancesByFlow.Remove('macApp') }
    $timings['EvaluateMs'] = $clock.ElapsedMilliseconds

    Write-ITStatus 'Analysis 4 of 5: reading the facts of the Mac (device, collection, network, settings, identity, security, local administrators, updates, Microsoft apps) and making the findings.' -Kind Phase
    $findings = [System.Collections.Generic.List[object]]::new()
    foreach ($flowId in @($instancesByFlow.Keys)) {
        if ($flowErrors.ContainsKey($flowId)) { continue }
        foreach ($instance in $instancesByFlow[$flowId]) {
            try { foreach ($finding in @(Get-ITInstanceFinding -Instance $instance -Context $context)) { if ($null -ne $finding) { $finding | Add-Member -NotePropertyName Instance -NotePropertyValue $instance -Force; $findings.Add($finding) } } }
            catch { $limits.Add("Findings for $flowId '$($instance.Label)' could not be made: $(Format-ITFoundValue $_.Exception.GetBaseException().Message 300) ($(Get-ITErrorWhere -ErrorRecord $_))") }
        }
    }
    # Stable IDs: rule, then subject, then first time (ordinal), as in Invoke-ITAnalysis.
    $findingArray = [object[]]$findings.ToArray()
    if ($findingArray.Count -gt 1) {
        $keys = [string[]]@(foreach ($finding in $findingArray) { '{0}|{1}|{2}|{3}' -f $finding.Rule, $finding.InstanceKey, $(if ($finding.FirstSeenUtc) { $finding.FirstSeenUtc.ToString('o') }), $finding.Step })
        [Array]::Sort([Array]$keys, [Array]$findingArray, [System.Collections.IComparer][System.StringComparer]::Ordinal)
    }
    $counters = @{}
    foreach ($finding in $findingArray) {
        $counters[$finding.Rule] = 1 + [int]$counters[$finding.Rule]
        $finding.Id = '{0}.{1}' -f $finding.Rule, $counters[$finding.Rule]
    }
    $timings['FlowFindingsMs'] = $clock.ElapsedMilliseconds

    $facts = $null
    try {
        $limited = @{}
        if ($null -ne $flowIds) { $limited['Flow'] = $flowIds }
        $facts = Get-ITMacFactSet -Session $Session -LapsAccount $LapsAccount @limited
        # What the chosen modes leave out is said, so a missing part is never taken for missing evidence.
        if ($facts.LeftOut.Count) {
            $limits.Add("Left out by the mode ($modeText$(if ($modeText -cne $chosen.Text) { ", asked for as $($chosen.Text)" })): $($facts.LeftOutText). Run with -Mode All for everything.")
            if ("$LapsAccount".Trim() -and $facts.LeftOut -contains 'LocalAdministrators') { $limits.Add("The name given with -MacLapsAccount was not used: the mode ($modeText) leaves out the local administrators.") }
        }
        foreach ($property in $facts.Timings.PSObject.Properties) { $timings["Facts.$($property.Name)"] = $property.Value }
        $facts.PSObject.Properties.Remove('Timings')
    }
    catch { $limits.Add("The facts (device, collection, network, settings, identity) could not be made: $(Format-ITFoundValue $_.Exception.GetBaseException().Message 300) ($(Get-ITErrorWhere -ErrorRecord $_))") }
    # What Intune was running when an unexpected administrator was made is known from the flows, so it is added here, before the findings join.
    if ($null -ne $facts -and $null -ne $facts.LocalAdministrators) {
        try {
            $followed = @('macApp', 'macScript' | Where-Object { $instancesByFlow.Contains($_) -and -not $flowErrors.ContainsKey($_) }).Count -eq 2
            $ran = [object[]]@(foreach ($flowId in 'macApp', 'macScript') { if ($instancesByFlow.Contains($flowId) -and -not $flowErrors.ContainsKey($flowId)) { $instancesByFlow[$flowId] } })
            Add-ITMacAdministratorRun -Administrators $facts.LocalAdministrators -Instance $ran -Followed $followed -Coverage $coverage['Agent:IntuneMDMDaemon'] -TimeMode $timeMode -TimeZone $(if ($null -ne $Session.TimeZone) { $Session.TimeZone.Info })
        }
        catch { $limits.Add("What Intune was running when an unexpected administrator was made could not be worked out: $(Format-ITFoundValue $_.Exception.GetBaseException().Message 300) ($(Get-ITErrorWhere -ErrorRecord $_))") }
    }
    $timings['FactsMs'] = $clock.ElapsedMilliseconds

    if ($null -ne $facts) {
        try {
            $joined = Merge-ITFactFinding -Findings $findingArray -Facts $facts -EvidenceEndUtc $evidenceEnd
            foreach ($text in $joined.Limits) { $limits.Add($text) }
            foreach ($entry in $joined.Unrecognised) { $index.Unrecognised.Add($entry) }
            # Fact findings have no flow instance, so no issue map (New-ITIssueMap gives none for a null instance).
            foreach ($finding in $joined.Findings) { if ($null -eq $finding.PSObject.Properties['Instance']) { $finding | Add-Member -NotePropertyName Instance -NotePropertyValue $null } }
            $findingArray = [object[]]$joined.Findings
        }
        catch { $limits.Add("The fact findings could not join the findings: $(Format-ITFoundValue $_.Exception.GetBaseException().Message 300) ($(Get-ITErrorWhere -ErrorRecord $_)). They are still in Facts.Findings, without a state.") }
    }
    $timings['FindingsMs'] = $clock.ElapsedMilliseconds

    Write-ITStatus 'Analysis 5 of 5: choosing the main issue, and drawing the issue maps and the timeline.' -Kind Phase
    $ordered = @()
    # Not wrapped in @(): the function returns the ordered array as one object.
    try { $ordered = Select-ITMainIssue -Findings $findingArray -Context $context -Autopilot $false }
    catch {
        $ordered = @(Get-ITFallbackOrder -Findings $findingArray)
        $limits.Add("The main issue could not be chosen by the module's rules, so the most severe finding is shown first: $(Format-ITFoundValue $_.Exception.GetBaseException().Message 300) ($(Get-ITErrorWhere -ErrorRecord $_))")
    }
    $main = $null
    $heading = $null
    $basis = $null
    $stillPresent = @($ordered | Where-Object { $_.State -eq 'stillPresent' })
    $cannotTell = @($ordered | Where-Object { $_.State -eq 'cannotTell' })
    if ($stillPresent.Count) { $main = $stillPresent[0]; $heading = $main.Title; $basis = 'stillPresent' }
    elseif ($cannotTell.Count) { $main = $cannotTell[0]; $heading = "Cannot tell whether this is still present: $($main.Title)"; $basis = 'cannotTell' }
    else { $heading = $(if ($null -eq $flowIds) { 'No problems found in what this module reads from a Mac' } else { "No problems found in what the mode ($modeText) reads from a Mac" }); $basis = 'noProblem' }
    # A fact finding has no map: Main is null when it is the main issue, and it is not among Others. Without a main
    # issue the agent's check-in is drawn with its evidence, as the IME check-in is on Windows.
    $mainMap = $null
    try {
        if ($null -ne $main) { $mainMap = New-ITIssueMap -Finding $main -Instance $main.Instance -Heading $heading }
        elseif ($instancesByFlow.Contains('macAgentCheckIn') -and $instancesByFlow['macAgentCheckIn'].Count) { $mainMap = New-ITIssueMap -Instance $instancesByFlow['macAgentCheckIn'][0] -Heading $heading }
    }
    catch { $limits.Add("The issue map of the main issue could not be drawn: $(Format-ITFoundValue $_.Exception.GetBaseException().Message 300) ($(Get-ITErrorWhere -ErrorRecord $_))") }
    $others = @(foreach ($finding in $ordered) {
            if ($null -ne $main -and $finding.Id -eq $main.Id) { continue }
            if ($finding.State -in 'recovered', 'earlier') { continue }
            $map = $null
            try { $map = New-ITIssueMap -Finding $finding -Instance $finding.Instance -Heading $finding.Title }
            catch { $limits.Add("The issue map of $($finding.Id) could not be drawn: $(Format-ITFoundValue $_.Exception.GetBaseException().Message 300) ($(Get-ITErrorWhere -ErrorRecord $_))") }
            if ($null -ne $map) { $map }
        })
    $issueMaps = [pscustomobject]@{
        PSTypeName = 'IntuneTroubleshooter.IssueMaps'
        Heading    = $heading
        Basis      = $basis
        Main       = $mainMap
        Others     = $others
        Earlier    = [string[]]@($ordered | Where-Object { $_.State -eq 'earlier' } | ForEach-Object { $_.Id })
        Recovered  = [string[]]@($ordered | Where-Object { $_.State -eq 'recovered' } | ForEach-Object { $_.Id })
        Order      = [string[]]@($ordered | ForEach-Object { $_.Id })
    }

    # Views: apps under Applications, scripts under Scripts, updates of macOS and of Microsoft apps under Updates, the check-in under Flows. One that cannot be made is a limit.
    $flowViews = [System.Collections.Generic.List[object]]::new()
    $applications = [System.Collections.Generic.List[object]]::new()
    $scripts = [System.Collections.Generic.List[object]]::new()
    $updates = [System.Collections.Generic.List[object]]::new()
    foreach ($flowId in $instancesByFlow.Keys) {
        foreach ($instance in $instancesByFlow[$flowId]) {
            if ($null -eq $instance) { continue }
            try {
                $view = ConvertTo-ITInstanceView -Instance $instance
                Add-ITMacManagementDetail -View $view -Instance $instance
                switch ($flowId) {
                    'macApp' { $applications.Add($view); break }
                    'macScript' { $scripts.Add($view); break }
                    { $_ -in 'macUpdate', 'macAppUpdate' } { $updates.Add($view); break }
                    default { $flowViews.Add($view) }
                }
            }
            catch { $limits.Add("$flowId '$($instance.Label)' could not be listed: $(Format-ITFoundValue $_.Exception.GetBaseException().Message 300) ($(Get-ITErrorWhere -ErrorRecord $_))") }
        }
    }
    # Which apps are assigned is known from the flows, so how long the setup took with them is added to the facts here.
    if ($null -ne $facts -and $null -ne $facts.Setup) {
        try {
            $setupViews = $(if ($forSetup) { @(foreach ($instance in $setupApps) { ConvertTo-ITInstanceView -Instance $instance }) } else { $applications.ToArray() })
            Add-ITMacSetupProgress -Setup $facts.Setup -Session $Session -Instance $setupApps -View $setupViews -PlatformSso (Get-ITPropertyValue $facts.Identity 'PlatformSso')
        }
        catch { $limits.Add("How long the setup took with the assigned apps and Platform SSO could not be worked out: $(Format-ITFoundValue $_.Exception.GetBaseException().Message 300) ($(Get-ITErrorWhere -ErrorRecord $_))") }
    }
    # What became of the updates of each Microsoft app is known from the flow, so it is added to the facts here.
    if ($null -ne $facts -and $null -ne $facts.AppUpdates) {
        try { Add-ITMacAppUpdateProgress -AppUpdates $facts.AppUpdates -Session $Session -Instance @($instancesByFlow['macAppUpdate'] | Where-Object { $null -ne $_ }) }
        catch { $limits.Add("How the updates of the Microsoft apps stand could not be worked out: $(Format-ITFoundValue $_.Exception.GetBaseException().Message 300) ($(Get-ITErrorWhere -ErrorRecord $_))") }
    }
    $flowCoverage = @(foreach ($flow in $macFlows) {
            $inMode = $null -eq $flowIds -or $flowIds -contains $flow.Id
            $instances = @($instancesByFlow[$flow.Id] | Where-Object { $null -ne $_ })
            $outcomes = [ordered]@{}
            foreach ($instance in $instances) { if ($instance.Outcome) { $outcomes[$instance.Outcome] = 1 + [int]$outcomes[$instance.Outcome] } }
            $sources = [string[]]@(foreach ($entry in $sourceCoverage) { if ($entry.Flows -contains $flow.Id) { $entry.Name } })
            $missing = [string[]]@(foreach ($entry in $sourceCoverage) { if ($entry.Flows -contains $flow.Id -and -not $entry.Present) { $entry.Name } })
            $reason = $null
            if (-not $inMode) { $reason = "Not in mode $modeText." }
            elseif ($flowErrors.ContainsKey($flow.Id)) { $reason = $flowErrors[$flow.Id] }
            elseif ($instances.Count -eq 0) { $reason = $(if ($missing.Count -eq $sources.Count) { 'None of its sources is in the package.' } else { 'No record of this flow in the package.' }) }
            [pscustomobject]@{
                PSTypeName     = 'IntuneTroubleshooter.FlowCoverage'
                Flow           = $flow.Id
                Title          = $flow.Title
                InMode         = $inMode
                Assessed       = ($inMode -and -not $flowErrors.ContainsKey($flow.Id))
                Instances      = $instances.Count
                Outcomes       = $outcomes
                Sources        = $sources
                SourcesMissing = $missing
                Reason         = $reason
            }
        })

    $timeline = @()
    try { $timeline = @(Get-ITAnalysisTimeline -InstancesByFlow $instancesByFlow -Findings $findingArray -Context $context) }
    catch { $limits.Add("The timeline could not be made: $(Format-ITFoundValue $_.Exception.GetBaseException().Message 300) ($(Get-ITErrorWhere -ErrorRecord $_))") }
    foreach ($finding in $findingArray) { $finding.PSObject.Properties.Remove('Instance') }

    $uniqueLimits = [System.Collections.Generic.List[string]]::new()
    foreach ($text in $limits) { if (-not $uniqueLimits.Contains($text)) { $uniqueLimits.Add($text) } }
    $severityCounts = [ordered]@{}
    foreach ($severity in 'Critical', 'High', 'Medium', 'Low', 'Informational') { $severityCounts[$severity] = @($findingArray | Where-Object { $_.Severity -eq $severity }).Count }
    $applicationCounts = [ordered]@{}
    foreach ($view in $applications) {
        $name = $(if ($view.Outcome) { [string]$view.Outcome } else { 'NotEvaluated' })
        $applicationCounts[$name] = 1 + [int]$applicationCounts[$name]
    }
    $unrecognised = @(Group-ITUnrecognised -Entries $index.Unrecognised)
    $timings['TotalMs'] = $clock.ElapsedMilliseconds
    Write-ITStatus "Analysis finished in $(Format-ITStatusSeconds $clock.ElapsedMilliseconds): $($findingArray.Count) finding(s), $($uniqueLimits.Count) limit(s). Main issue: $heading" -Kind Success

    [pscustomobject]@{
        PSTypeName    = 'IntuneTroubleshooter.AnalysisResult'
        SchemaVersion = $Knowledge.ResultSchemaVersion
        # The platform of the device. A result without it was made before there were others, and is from Windows.
        Platform      = 'macOS'
        Module        = [pscustomobject]@{ Name = 'IntuneTroubleshooter'; Version = (Get-ITModuleManifest).Version }
        Run           = [pscustomobject]@{ StartedUtc = $startedUtc; Edition = $PSVersionTable.PSEdition; PSVersion = $PSVersionTable.PSVersion.ToString(); Timings = $timings; Note = 'Run differs between runs and editions; compare results without it.' }
        Package       = [pscustomobject]@{
            Path           = $Session.Path
            SourceType     = [string]$Session.SourceType
            CollectedAtUtc = $Session.CollectedAtUtc
            TimeZone       = $(if ($null -ne $Session.TimeZone) { [string]$Session.TimeZone.Id })
            TimeZoneSource = $(if ($null -ne $Session.TimeZone) { [string]$Session.TimeZone.Source })
            EvidenceEndUtc = $evidenceEnd
            ImeClock       = $null
        }
        Facts         = $facts
        Mode          = $modeText
        Purpose       = [pscustomobject]@{ PSTypeName = 'IntuneTroubleshooter.AnalysisPurpose'; Autopilot = $false; Why = [string[]]@(); RecentDays = $null }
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
            Modes       = [string[]]@($(if ($null -ne $MacKnowledge) { $MacKnowledge.Modes.Keys | Sort-Object } else { 'All' }))
            NotAssessed = @(if ($null -ne $MacKnowledge) { $MacKnowledge.NotAssessed })
            # The names of Mac apps come from the same records as their steps, so there is no coverage of names.
            AppNames    = $null
        }
        Findings        = $findingArray
        IssueMaps       = $issueMaps
        RootCauseChains = @()
        Flows           = $flowViews.ToArray()
        Applications    = $applications.ToArray()
        Scripts         = $scripts.ToArray()
        Autopilot       = $null
        Updates         = $updates.ToArray()
        Timeline        = $timeline
        Limits          = [string[]]$uniqueLimits.ToArray()
        Unrecognised    = $unrecognised
        Noise           = [ordered]@{}
        # The data the flows were followed with: the Mac files. ResultSchema is the module's one schema, from the Windows data.
        DataVersions    = [pscustomobject]@{ IssueFlows = $ruleSet.IssueFlowsVersion; IssueFlowsStatus = $ruleSet.IssueFlowsStatus; AnalysisRules = $ruleSet.RulesVersion; ResultSchema = $Knowledge.ResultSchemaVersion }
    }
}
