function Read-ITMacAgentProcess {
    <#
    .SYNOPSIS
        Reads commands/agent.txt: whether the Microsoft Intune agent is installed, and which of its processes ran.
    .DESCRIPTION
        The file holds 'ls -l /Library/Intune', a line 'processes', and the lines of ps that name Intune, with their header. A
        process is known by the name at the end of its path. Installed is null when ls gave neither the folder's content nor
        'No such file or directory'; ListRead is false when the header of ps is not there, so a missing list is never
        taken for a process that does not run. The name of the user a process runs as is not kept.
    .OUTPUTS
        An object with Installed, InstalledWhy, ListRead, Processes (name -> the start time as ps wrote it).
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseLiteralInitializerForHashtable', '', Justification = 'Process names are compared ordinally; a literal is case-insensitive.')]
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyString()][string] $Text, [Parameter(Mandatory)][string] $App)
    $result = [pscustomobject]@{ Installed = $null; InstalledWhy = $null; ListRead = $false; Processes = (New-Object System.Collections.Hashtable ([System.StringComparer]::Ordinal)) }
    $folder = [System.Collections.Generic.List[string]]::new()
    $inList = $false
    foreach ($line in ($Text -split "`r?`n")) {
        if ($line.Trim() -eq '') { continue }
        if (-not $inList) { if ($line.Trim() -ceq 'processes') { $inList = $true } else { $folder.Add($line.Trim()) }; continue }
        if ($line -match '^\s*PID\s+USER\b') { $result.ListRead = $true; continue }
        # PID, user, start (words and digits), then the path of the program, which can hold spaces.
        if ($line -match '^\s*\d+\s+\S+\s+(?<started>[^/]*?)\s+/(?:.*/)?(?<name>[^/]+?)\s*$' -and -not $result.Processes.ContainsKey($Matches['name'])) { $result.Processes[$Matches['name']] = $Matches['started'].Trim() }
    }
    $listing = $folder.ToArray()
    if (@($listing | Where-Object { $_.EndsWith($App, [System.StringComparison]::Ordinal) }).Count) { $result.Installed = $true }
    elseif (@($listing | Where-Object { $_ -match 'No such file or directory' }).Count) { $result.Installed = $false }
    elseif (@($listing | Where-Object { $_ -match '^total \d+' }).Count -and @($listing | Where-Object { $_ -match '^ls:' }).Count -eq 0) { $result.Installed = $false }
    elseif ($listing.Count) { $result.InstalledWhy = "the list of /Library/Intune reads '$(Format-ITFoundValue $listing[0] 200)'." }
    else { $result.InstalledWhy = 'the list of /Library/Intune is empty.' }
    $result
}

function Get-ITMacAgentFact {
    <#
    .SYNOPSIS
        Whether the Microsoft Intune agent is on the Mac and was running when the package was collected, with the finding
        Agent.NotRunning when it is installed and its service was not among the processes.
    .DESCRIPTION
        One snapshot, from commands/agent.txt. An agent that is not installed is no finding: Intune installs it only when
        something assigned needs it, and the package does not say whether something does. A list of processes that is
        not there is said, and never taken as 'not running'. The part of the agent that runs for the signed-in user is shown and not judged.

        LogLastUtc is the time of the last record in the agent's log, when the log is in the package and its times are known.
        Evidence: Read, Partial (Reason names what is missing) or NoEvidence.
    .OUTPUTS
        IntuneTroubleshooter.MacAgent.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Session)
    $problems = New-Object 'System.Collections.Generic.List[object]'
    $catalog = Get-ITFactCatalog -Name AgentMac
    $words = Get-ITPropertyValue $catalog 'words'
    $labels = Get-ITPropertyValue $catalog 'labels'
    $names = Get-ITPropertyValue $catalog 'processes'
    $references = [ordered]@{}
    foreach ($property in (Get-ITPropertyValue $catalog 'references').PSObject.Properties) { $references[$property.Name] = [pscustomobject]@{ title = [string]$property.Value.title; url = [string]$property.Value.url } }
    $captured = $(if ($Session.CollectedAtUtc -is [datetime]) { $Session.CollectedAtUtc })
    $read = Read-ITMacText -Session $Session -Path ([string]$catalog.file) -Request ([string]$catalog.request)
    $why = $(if ($read.Error) { "$($read.Path) could not be read: $($read.Error)" } elseif (-not $read.Found) { [string]$read.Reason })
    if ($read.Error) { Add-ITFactProblem -List $problems -Area 'Agent' -Source $read.Path -Message $read.Error }
    $found = Read-ITMacAgentProcess -Text $(if ($why) { '' } else { [string]$read.Text }) -App ([string]$catalog.app)
    if (-not $why) { $why = $found.InstalledWhy }
    $service = [string]$names.service
    $user = [string]$names.user
    $installed = $found.Installed
    $running = $(if ($found.Processes.ContainsKey($service)) { $true } elseif ($found.ListRead) { $false })
    # A service that runs is installed, whatever the list of the folder says.
    if ($running) { $installed = $true }
    $userRunning = $(if ($found.Processes.ContainsKey($user)) { $true } elseif ($found.ListRead) { $false })

    # The agent's log, read for the flows already; without it, or with times that are not known, there is no time here.
    $hasLog = $false
    $logLast = $null
    try { foreach ($source in @(Get-ITSourceStatus -Session $Session -Name 'Agent:IntuneMDMDaemon')) { $hasLog = [bool]$source.Present; if ($source.LastUtc -is [datetime]) { $logLast = $source.LastUtc } } }
    catch { Write-Verbose "The agent's log has no status: $($_.Exception.Message)" }

    $source = [string]$read.Path
    $rows = [System.Collections.Generic.List[object]]::new()
    $row = { param([string] $Id, [string] $State, [string] $Text, [string] $Detail) $rows.Add([pscustomobject]@{ Id = $Id; Label = [string](Get-ITPropertyValue $labels $Id); State = $State; Text = $Text; Detail = $(if ($Detail) { $Detail }); Source = $source }) }
    $started = { param([string] $Name) if ("$($found.Processes[$Name])") { "Started $(Format-ITFoundValue ([string]$found.Processes[$Name]) 60), by the Mac's own clock." } }
    & $row 'installed' $(if ($installed) { 'ok' } else { 'neu' }) $(if ($null -eq $installed) { 'Not known' } elseif ($installed) { 'Installed' } else { 'Not installed' }) $(if ($installed) { "/Library/Intune/$($catalog.app)" })
    if ($installed -ne $false) {
        & $row 'service' $(if ($null -eq $running) { 'neu' } elseif ($running) { 'ok' } elseif ($installed) { 'bad' } else { 'neu' }) $(if ($null -eq $running) { 'Not known' } elseif ($running) { 'Running' } else { 'Not running' }) "$service.$(if ($running) { " $(& $started $service)" })"
        & $row 'user' $(if ($userRunning) { 'ok' } else { 'neu' }) $(if ($null -eq $userRunning) { 'Not known' } elseif ($userRunning) { 'Running' } else { 'Not running' }) "$user. $(if ($userRunning) { & $started $user } else { [string]$words.userNotSeen })"
    }
    if ($null -ne $logLast) { & $row 'log' 'neu' (Format-ITMacFindingTime $logLast) ''; $rows[$rows.Count - 1].Source = 'the agent''s log' }

    $answer = $(if ($null -eq $installed) { ([string]$words.unknown).Replace('{reason}', $(if ($why) { $why } else { 'the package does not say.' })) }
        elseif (-not $installed) { [string]$words.notInstalled + $(if ($hasLog) { [string]$words.wasInstalled }) }
        elseif ($null -eq $running) { [string]$words.notKnown }
        elseif ($running) { [string]$words.running }
        else { [string]$words.notRunning })
    $findings = @()
    if ($installed -and $running -eq $false) {
        $rule = Get-ITPropertyValue $catalog 'finding'
        $logText = $(if ($null -ne $logLast) { ([string]$rule.log).Replace('{time}', (Format-ITMacFindingTime $logLast)) })
        $findings = @([pscustomobject]@{
                PSTypeName      = 'IntuneTroubleshooter.FactFinding'
                Id              = [string]$rule.id
                Category        = [string]$rule.category
                Title           = [string]$rule.title
                Severity        = [string]$rule.severity
                Confidence      = [string]$rule.confidence
                Summary         = ([string]$rule.summary).Replace('{service}', $service).Replace('{log}', "$logText")
                Cause           = $null
                Mark            = 'Documented'
                Recommendations = [string[]]@(Get-ITPropertyList $rule 'recommendations')
                References      = @(foreach ($name in @(Get-ITPropertyList $rule 'references')) { if ($references.Contains([string]$name)) { $references[[string]$name] } })
                Evidence        = @([pscustomobject]@{ PSTypeName = 'IntuneTroubleshooter.Evidence'; SourceFile = $source; Record = $null; Timestamp = $captured; TimeBasis = 'Utc'; EventId = $null; CorrelationId = $null; Excerpt = "The list of processes has no line for $service." })
                Setting         = $null
                InstanceKey     = [string]$rule.key
                Subject         = $null
                Problem         = New-ITFindingProblem ([string]$rule.problem) ([string]$rule.problems)
                ErrorCode       = $null
            })
    }
    $evidence = $(if ($null -eq $installed -and $null -eq $running) { 'NoEvidence' } elseif ($null -eq $installed -or ($installed -and $null -eq $running)) { 'Partial' } else { 'Read' })
    [pscustomobject]@{
        PSTypeName  = 'IntuneTroubleshooter.MacAgent'
        Evidence    = $evidence
        Reason      = $(if ($evidence -eq 'NoEvidence') { $why } elseif ($evidence -eq 'Partial') { 'The list of processes, or of the agent''s folder, is not in the package.' })
        CapturedUtc = $captured
        Installed   = $installed
        Running     = $running
        UserRunning = $userRunning
        LogLastUtc  = $logLast
        Answer      = $answer
        Rows        = [object[]]$rows.ToArray()
        References  = [pscustomobject]$references
        Findings    = [object[]]$findings
        Problems    = $problems.ToArray()
    }
}

function Get-ITMacAgentRunState {
    <#
    .SYNOPSIS
        The state of the finding Agent.NotRunning: stillPresent at collection, or cannotTell when the agent wrote in its log so
        shortly before (Data/Facts/AgentMac.json, restartMinutes) that it may have been starting again.
    .OUTPUTS
        An object with State, Why and SeenUtc.
    #>
    [CmdletBinding()]
    param([AllowNull()] $Agent)
    $seen = Get-ITPropertyValue $Agent 'CapturedUtc'
    $last = Get-ITPropertyValue $Agent 'LogLastUtc'
    if ($seen -isnot [datetime]) { $seen = $null }
    $minutes = Get-ITMacRuleNumber -Rule (Get-ITFactCatalog -Name AgentMac) -Name 'restartMinutes' -Default 10
    if ($null -ne $seen -and $last -is [datetime] -and [Math]::Abs(($seen - $last).TotalMinutes) -le $minutes) {
        return [pscustomobject]@{ State = 'cannotTell'; Why = "The agent wrote in its log at $(Format-ITMacFindingTime $last), within $minutes minutes of the collection, so it may have been starting again."; SeenUtc = $seen }
    }
    [pscustomobject]@{ State = 'stillPresent'; Why = "This is how the Mac was when the package was collected$(if ($null -ne $seen) { ", at $(Format-ITMacFindingTime $seen)" }). It is one snapshot, so a start since then does not show here."; SeenUtc = $seen }
}
