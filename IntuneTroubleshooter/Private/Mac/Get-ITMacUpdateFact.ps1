function Get-ITMacUpdateFact {
    <#
    .SYNOPSIS
        What a Mac package says about updates of macOS beside the update flow: the version that runs, what is on offer,
        what was installed and when, and what policy asks for.
    .DESCRIPTION
        Now and Policy each carry Answer and Rows for the page: Label, State (ok, warn, bad or neu), Text, Detail and
        Source, as the Security facts do. An update that is merely on offer is neu: it is not a problem by itself.

        What policy asks for comes from two places. The declarations of the MDM server (declarative management), with a
        version and an enforced time, are read from macOS's own state, or from the log when a package of an older
        collector lacks that (Get-ITMacUpdateDeclaration). The settings for updates in the installed profiles are read
        from the settings facts (-Settings). Apple ended those with macOS 27, and the row says so when the Mac runs it.

        Findings: MUPD-001, a declaration whose enforced time is past while the Mac runs an older version, and MUPD-003,
        a declaration macOS did not take. A failed update is a flow finding (Get-ITMacUpdateFinding).

        Evidence: Read, Partial (some sources gave nothing: Reason names them) or NoEvidence.
    .OUTPUTS
        IntuneTroubleshooter.MacUpdates.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Session, $Settings)
    $problems = New-Object 'System.Collections.Generic.List[object]'
    $findings = New-Object 'System.Collections.Generic.List[object]'
    $missing = New-Object 'System.Collections.Generic.List[string]'
    $catalog = Get-ITFactCatalog -Name UpdatesMac
    $labels = Get-ITPropertyValue $catalog 'policyLabels'
    $payloads = Get-ITPropertyValue $catalog 'payloads'
    $captured = $(if ($Session.CollectedAtUtc -is [datetime]) { $Session.CollectedAtUtc })
    $references = [ordered]@{}
    foreach ($property in (Get-ITPropertyValue $catalog 'references').PSObject.Properties) { $references[$property.Name] = [pscustomobject]@{ PSTypeName = 'IntuneTroubleshooter.Reference'; Title = [string]$property.Value.title; Url = [string]$property.Value.url } }
    $row = { param([string] $Id, [string] $Label, [string] $State, [string] $Text, [string] $Detail, [string] $Source) [pscustomobject]@{ Id = $Id; Label = $Label; State = $State; Text = $Text; Detail = $(if ($Detail) { $Detail }); Source = $(if ($Source) { $Source }) } }
    $makeFinding = {
        param([string] $Name, [hashtable] $Values, [string] $Source, [string] $Excerpt, [string] $Subject, [string] $Confidence, $Record, $Time)
        $words = Get-ITPropertyValue (Get-ITPropertyValue $catalog 'findings') $Name
        $put = { param([string] $Template) foreach ($key in $Values.Keys) { $Template = $Template.Replace("{$key}", [string]$Values[$key]) }; $Template }
        [pscustomobject]@{
            PSTypeName      = 'IntuneTroubleshooter.FactFinding'
            Id              = [string]$words.id
            Category        = [string]$words.category
            Title           = & $put ([string]$words.title)
            Severity        = [string]$words.severity
            Confidence      = $(if ($Confidence) { $Confidence } else { [string]$words.confidence })
            Summary         = & $put ([string]$words.summary)
            Cause           = $null
            Mark            = 'Documented'
            Recommendations = [string[]]@([string]$words.recommendation)
            References      = @(foreach ($name in @(Get-ITPropertyList $words 'references')) { if ($references.Contains([string]$name)) { $references[[string]$name] } })
            Evidence        = @([pscustomobject]@{ PSTypeName = 'IntuneTroubleshooter.Evidence'; SourceFile = $Source; Record = $Record; Timestamp = $Time; TimeBasis = 'Utc'; EventId = $null; CorrelationId = $null; Excerpt = $Excerpt })
            Setting         = $null
            InstanceKey     = & $put ([string]$words.key)
            Subject         = $Subject
            Problem         = New-ITFindingProblem ([string]$words.problem) ([string]$words.problems)
            ErrorCode       = $(if ($Values['code']) { [string]$Values['code'] })
        }
    }

    # ---- what the package holds ----
    $null = Register-ITMacUpdateSource -Session $Session
    $running = Get-ITMacRunningVersion -Session $Session
    if (-not $running.Version) { $missing.Add('the version of macOS (sw_vers)') }
    $history = Get-ITMacUpdateHistory -Session $Session
    foreach ($text in $history.Problems) { Add-ITFactProblem -List $problems -Area 'Updates' -Source $history.Source -Message $text }
    if (-not $history.Read) { $missing.Add('the list of installed updates') }
    $preferences = Read-ITMacJson -Session $Session -Path 'commands/software-update.json' -Request '/Library/Preferences/com.apple.SoftwareUpdate.plist'
    if ($preferences.Error) { Add-ITFactProblem -List $problems -Area 'Updates' -Source $preferences.Path -Message $preferences.Error }
    # The collector always writes whether macOS had a list of updates on offer. Without that the file is in another form.
    elseif ($null -ne $preferences.Data -and (Get-ITPropertyValue $preferences.Data 'offeredListed') -isnot [bool]) { Add-ITFactProblem -List $problems -Area 'Updates' -Source $preferences.Path -Kind Unrecognised -Message "Whether macOS had a list of updates on offer is not recorded in the form this module reads ('$(Format-ITFoundValue (Get-ITPropertyValue $preferences.Data 'offeredListed') 60)'), so what is on offer is not known." }
    if ($null -eq $preferences.Data) { $missing.Add('what macOS offers and how updates are set (com.apple.SoftwareUpdate)') }
    $declared = Get-ITMacUpdateDeclaration -Session $Session
    if ($declared.Error) { Add-ITFactProblem -List $problems -Area 'Updates' -Source $declared.Path -Message $declared.Error }
    if (-not $declared.Read) { $missing.Add('the declarations for updates') }
    $values = $(if ($null -ne $preferences.Data) { Get-ITPropertyValue $preferences.Data 'values' })

    # ---- now ----
    $offered = @()
    $offeredOdd = $false
    $offeredKnown = $null -ne $preferences.Data -and (Get-ITPropertyValue $preferences.Data 'offeredListed') -eq $true
    if ($offeredKnown) {
        $list = Get-ITPropertyValue $preferences.Data 'offered'
        # The collector writes a list, empty when nothing is on offer. Anything else is not read as "nothing on offer".
        if ($list -isnot [System.Collections.IList] -or @($list | Where-Object { $_ -isnot [System.Management.Automation.PSCustomObject] }).Count) {
            $offeredOdd = $true
            Add-ITFactProblem -List $problems -Area 'Updates' -Source $preferences.Path -Kind Unrecognised -Message 'The list of updates on offer is not in the form this module reads, so what is on offer is not fully known.'
        }
        $offered = @(foreach ($item in $list) { if ($item -is [System.Management.Automation.PSCustomObject]) { [pscustomobject]@{ Name = [string](Get-ITPropertyValue $item 'name'); Version = [string](Get-ITPropertyValue $item 'version'); MacOS = ((Get-ITPropertyValue $item 'macOS') -eq $true) } } })
        if ($offeredOdd -and $offered.Count -eq 0) { $offeredKnown = $false }
    }
    # The list can still hold a version the Mac installed since.
    $newer = @($offered | Where-Object { $_.MacOS -and (Compare-ITMacVersion $running.Version $_.Version) -ne 0 })
    $other = @($offered | Where-Object { -not $_.MacOS })
    $rows = New-Object 'System.Collections.Generic.List[object]'
    $runningText = $(if ($running.Version) { "macOS $($running.Version)$(if ($running.Build) { " ($($running.Build))" })" } else { 'Not known' })
    $rows.Add((& $row 'running' 'Version that runs' 'neu' $runningText $(if ($running.Reason) { $running.Reason } else { 'At collection.' }) $running.Path))
    $offerText = $(if (-not $offeredKnown) { 'Not known' } elseif ($newer.Count) { @($newer | ForEach-Object { Format-ITFoundValue $_.Name 100 }) -join ', ' } else { 'No update of macOS' })
    $offerDetail = $(if (-not $offeredKnown) { $(if ($preferences.Reason) { [string]$preferences.Reason } elseif ($offeredOdd) { 'The list of updates on offer could not be read.' } else { 'The list of updates on offer is not in the package.' }) }
        else { "macOS's own list$(if ($newer.Count) { '. An update on offer is not a problem by itself' })$(if ($other.Count) { ". Also on offer: $(@($other | ForEach-Object { Format-ITFoundValue $_.Name 100 }) -join ', ')" })." })
    $rows.Add((& $row 'offered' 'On offer' $(if ($offeredKnown -and $newer.Count -eq 0) { 'ok' } else { 'neu' }) $offerText $offerDetail $preferences.Path))
    $lastCheck = $null
    foreach ($name in 'LastSuccessfulDate', 'LastFullSuccessfulDate', 'LastSuccessfulMSUScanDate') {
        $time = ConvertTo-ITUtcValue (Get-ITPropertyValue $values $name)
        if ($time -is [datetime] -and ($null -eq $lastCheck -or $time -gt $lastCheck)) { $lastCheck = $time }
    }
    $code = Get-ITPropertyValue $values 'LastResultCode'
    $rows.Add((& $row 'check' 'Last look for updates that worked' 'neu' $(if ($null -ne $lastCheck) { Format-ITMacFindingTime $lastCheck } else { 'Not known' }) $(if ($null -ne $code -and [string]$code -ne '0') { "macOS wrote the result code $(Format-ITFoundValue $code 40) for its latest look. Apple does not document these codes." } elseif ($null -eq $lastCheck) { 'The package does not show it.' } else { '' }) $preferences.Path))
    $lastInstalled = $null
    foreach ($entry in $history.Entries) { if ($entry.MacOS -and $entry.Utc -is [datetime]) { $lastInstalled = $entry } }
    $dated = $null -ne $lastInstalled
    $anyMac = @($history.Entries | Where-Object { $_.MacOS })
    $rows.Add((& $row 'installed' 'Latest update of macOS installed' 'neu' $(if ($dated) { "$(Format-ITFoundValue $lastInstalled.Name 100), $(Format-ITMacFindingTime $lastInstalled.Utc)" } elseif ($anyMac.Count) { 'The date is not certain' } elseif ($history.Read) { 'None in the list' } else { 'Not known' }) $(if (-not $history.Read) { [string]$history.Reason } elseif ($anyMac.Count -and -not $dated) { 'The list below has the dates as the Mac wrote them.' } else { '' }) $history.Source))

    # ---- policy: declarations ----
    $policyRows = New-Object 'System.Collections.Generic.List[object]'
    $overdue = @($declared.Active | Where-Object { $_.Overdue -eq $true })
    foreach ($entry in $declared.Active) {
        $by = $(if ($entry.LocalText) { "Enforced by $(Format-ITFoundValue ($entry.LocalText -replace 'T', ' ') 40), the Mac's local time$(if ($entry.DeadlineUtc -is [datetime]) { " ($(Format-ITMacFindingTime $entry.DeadlineUtc))" })." } else { 'It names no enforced time.' })
        $where = $(if ($entry.FromLog) { ' This is the last declaration in the log; it may have been taken back since.' } else { '' })
        $state = 'neu'
        $now = ' The package does not show whether the Mac met it.'
        if ($entry.Reached -eq $true) { $state = 'ok'; $now = ' The Mac runs this version or a newer one.' }
        elseif ($entry.Overdue -eq $true) { $state = 'bad'; $now = ' The time was past at collection, and the Mac ran an older version.' }
        elseif ($entry.Overdue -eq $false) { $now = $(if ($null -ne $captured -and $captured -gt $entry.DeadlineUtc) { ' The time had passed less than an hour before collection: macOS still had time to install it.' } else { ' The time had not come at collection.' }) }
        $policyRows.Add((& $row 'declaration' 'Version Intune asks for' $state "macOS $(Format-ITFoundValue $entry.Version 40)" "$by$now$where" $entry.SourceFile))
    }
    if (@($declared.Active).Count -eq 0) { $policyRows.Add((& $row 'declaration' 'Version Intune asks for' 'neu' $(if ($declared.Read) { 'None' } else { 'Not known' }) $(if ($declared.Read) { 'macOS holds no declaration that asks for a version now.' } elseif ($declared.Reason) { [string]$declared.Reason } else { 'The declarations could not be read.' }) $declared.Path)) }

    # ---- policy: how the Mac is set ----
    $on = New-Object 'System.Collections.Generic.List[string]'
    $off = New-Object 'System.Collections.Generic.List[string]'
    foreach ($name in 'AutomaticCheckEnabled', 'AutomaticDownload', 'AutomaticallyInstallMacOSUpdates', 'CriticalUpdateInstall', 'ConfigDataInstall') {
        $value = Get-ITPropertyValue $values $name
        if ($value -isnot [bool]) { continue }
        $word = [string](Get-ITPropertyValue $labels $name)
        if ($value) { $on.Add($word) } else { $off.Add($word) }
    }
    if ($on.Count + $off.Count) {
        $detail = @($(if ($on.Count) { "On: $($on -join ', ')." }), $(if ($off.Count) { "Off: $($off -join ', ')." })) | Where-Object { $_ }
        $policyRows.Add((& $row 'automatic' 'What macOS does by itself' 'neu' $(if ($off.Count -eq 0) { 'On' } elseif ($on.Count -eq 0) { 'Off' } else { 'Partly on' }) "$($detail -join ' ') The Mac's own settings, set by the user or by policy." $preferences.Path))
    }

    # ---- policy: the installed profiles ----
    $settingsRead = $null -ne $Settings -and $Settings.Evidence -eq 'Read'
    $labelOrder = @($labels.PSObject.Properties | ForEach-Object { $_.Name })
    $policy = @(if ($settingsRead) {
            foreach ($entry in @($Settings.Settings)) {
                $type = [string]$entry.PayloadType
                $leaf = ([string]$entry.Setting -split '\.')[-1]
                if ($type -cne [string]$payloads.softwareUpdate -and -not ($type -ceq [string]$payloads.restrictions -and $leaf -cmatch '^(enforcedSoftwareUpdate|forceDelayed)')) { continue }
                [pscustomobject]@{
                    Setting = [string]$entry.Setting; Label = [string](Get-ITPropertyValue $labels $leaf); Value = $entry.Value; ValueDisplay = [string]$entry.ValueDisplay; ValueCollected = [bool]$entry.ValueCollected
                    PayloadType = $type; Profile = [string]$entry.Profile; Order = $(if ($labelOrder -ccontains $leaf) { [array]::IndexOf($labelOrder, $leaf) } else { 999 })
                }
            }
        }) | Sort-Object Order, Setting
    $policy = @($policy)
    $profilesPath = "$($Session.MacPrefix)commands/profiles.json"
    $ended = (Compare-ITMacVersion $running.Version ([string](Get-ITPropertyValue $catalog 'removedIn'))) -ge 0 -and $running.Version
    if (-not $settingsRead) { $missing.Add('the installed profiles') }
    $policyRows.Add((& $row 'profiles' 'Settings for updates in profiles' $(if ($policy.Count -and $ended) { 'warn' } else { 'neu' }) $(if (-not $settingsRead) { 'Not known' } elseif ($policy.Count -eq 0) { 'None' } elseif ($policy.Count -eq 1) { '1 setting' } else { "$($policy.Count) settings" }) $(
                if (-not $settingsRead) { 'The settings of the installed profiles could not be read.' }
                elseif ($policy.Count -and $ended) { "Apple ended these settings with macOS $([string](Get-ITPropertyValue $catalog 'removedIn')), so on this Mac they do nothing. Declarations take their place." }
                elseif ($policy.Count) { 'Apple ends these settings with macOS 27.0. Declarations take their place.' }
                else { 'No installed profile holds a setting for updates.' }) $profilesPath))

    # ---- findings ----
    foreach ($entry in $overdue) {
        $hours = ($captured - $entry.DeadlineUtc).TotalHours
        $late = $(if ($hours -ge 48) { "$([Math]::Floor($hours / 24)) days" } elseif ([Math]::Floor($hours) -le 1) { 'over an hour' } else { "$([Math]::Floor($hours)) hours" })
        $isOffered = @($newer | Where-Object { (Compare-ITMacVersion $_.Version $entry.Version) -eq 0 }).Count -gt 0
        $findings.Add((& $makeFinding 'overdue' @{
                    version = $entry.Version; local = ($entry.LocalText -replace 'T', ' '); utc = (Format-ITMacFindingTime $entry.DeadlineUtc); late = $late; running = $running.Version
                    progress = $(if ($isOffered) { ' macOS offers this version.' } elseif ($offeredKnown) { ' This version is not on macOS''s list of updates on offer.' })
                    basis = $(if ($entry.FromLog) { ' The declaration is the last one in the log; the package does not show whether it still applied.' })
                } $entry.SourceFile "Version $($entry.Version), enforced $($entry.LocalText) (local time)" "macOS $($entry.Version)" $(if ($entry.FromLog) { 'Possible' }) $null $captured))
    }
    $refused = New-Object 'System.Collections.Generic.List[object]'
    $takenAfter = $null
    foreach ($record in (Get-ITSourceData -Session $Session -Name 'Update:SoftwareUpdate')) {
        if ($record.Message -cmatch 'Failed to add declaration: .*?EnforcedInstallDate:(?<deadline>[^|]*)\|(?:[^|]*\|)*?VersionString:(?<version>[^|]*)\|.*?Error Domain=(?<domain>\S+) Code=(?<code>-?\d+)(?: "(?<detail>[^"]*)")?') {
            $refused.Add([pscustomobject]@{ Record = $record; Version = $Matches['version']; Deadline = $Matches['deadline']; Code = $Matches['code']; Text = $(if ($Matches.ContainsKey('detail')) { $Matches['detail'] }) })
            $takenAfter = $null
        }
        # The line that it is being scheduled comes before a refusal too, so only one with a version counts as taken.
        elseif ($refused.Count -and $null -eq $takenAfter -and $record.Message -cmatch 'Scheduling update with declaration: .*?EnforcedInstallDate:\d[^|]*\|(?:[^|]*\|)*?VersionString:(?<version>\d[^|]*)\|') { $takenAfter = [pscustomobject]@{ Utc = $record.TimestampUtc; Version = $Matches['version'] } }
    }
    $refusal = $null
    if ($refused.Count) {
        $last = $refused[$refused.Count - 1]
        $refusal = [pscustomobject]@{ Count = $refused.Count; FirstUtc = $refused[0].Record.TimestampUtc; LastUtc = $last.Record.TimestampUtc; TakenAfterUtc = $(if ($null -ne $takenAfter) { $takenAfter.Utc }); TakenVersion = $(if ($null -ne $takenAfter) { $takenAfter.Version }) }
        $findings.Add((& $makeFinding 'refused' @{
                    times = $(if ($refused.Count -eq 1) { 'once' } else { "$($refused.Count) times" }); when = (Format-ITMacFindingTime $last.Record.TimestampUtc); version = (Format-ITFoundValue $last.Version 80)
                    deadline = $(if ($last.Deadline -and $last.Deadline -cne '(null)') { "by $(Format-ITFoundValue $last.Deadline 40)" } else { 'with no enforced date' }); code = $last.Code
                    detail = $(if ($last.Text) { ": $(Format-ITFoundValue $last.Text 200)" })
                    hint = $(if ($last.Version -match '^\s*\{\{.*\}\}\s*$') { ' The version is a placeholder that was never filled in.' })
                    after = $(if ($null -ne $takenAfter) { " Later, $(Format-ITMacFindingTime $takenAfter.Utc), macOS took a declaration for macOS $(Format-ITFoundValue $takenAfter.Version 40)." })
                } $last.Record.SourceFile (Format-ITFoundValue $last.Record.Message 400) 'Software update declaration' '' $last.Record.Record $last.Record.TimestampUtc))
    }

    if ($null -ne $refusal) {
        $policyRows.Add((& $row 'refused' 'Declarations macOS did not take' $(if ($null -ne $takenAfter) { 'neu' } else { 'warn' }) ([string]$refusal.Count) "The latest $(Format-ITMacFindingTime $refusal.LastUtc). $(if ($null -ne $takenAfter) { "macOS took one after that, $(Format-ITMacFindingTime $refusal.TakenAfterUtc)." } else { 'The log shows none that it took after that.' }) Finding MUPD-003 says why." $refused[$refused.Count - 1].Record.SourceFile))
    }

    # ---- the answers ----
    $answer = $(if (-not $running.Version) { 'The package does not show which version of macOS the Mac runs.' }
        else { "The Mac runs $runningText.$(if ($newer.Count) { " $(@($newer | ForEach-Object { Format-ITFoundValue $_.Name 100 }) -join ' and ') $(if ($newer.Count -eq 1) { 'is' } else { 'are' }) on offer." } elseif ($offeredKnown) { ' macOS has no newer version on its list.' } else { ' The package does not show whether a newer one is on offer.' })" })
    $active = @($declared.Active)
    $policyAnswer = $(if ($overdue.Count) { "Intune asks for macOS $($overdue[0].Version), and its enforced time is past." }
        elseif ($active.Count) { "Intune asks for macOS $($active[-1].Version)$(if ($active[-1].Reached -eq $true) { ', which the Mac has.' } elseif ($active[-1].Reached -eq $false) { ', which is not installed yet.' } else { '.' })" }
        elseif ($declared.Read) { 'No declaration asks for a version of macOS now.' } else { 'The package does not show whether Intune asks for a version of macOS.' })
    $installed = [object[]]@($history.Entries | Select-Object Name, Version, Build, MacOS, Utc, Written, SourceFile, Record)
    [Array]::Reverse($installed)
    $evidence = $(if (-not $running.Version -and -not $history.Read -and $null -eq $preferences.Data -and -not $declared.Read) { 'NoEvidence' } elseif ($missing.Count) { 'Partial' } else { 'Read' })

    [pscustomobject]@{
        PSTypeName     = 'IntuneTroubleshooter.MacUpdates'
        Evidence       = $evidence
        Reason         = $(if ($evidence -ne 'Read') { "Not in the package: $($missing -join '; ')." })
        CapturedUtc    = $captured
        Version        = $running.Version
        Build          = $running.Build
        Offered        = [object[]]$offered
        OfferedKnown   = $offeredKnown
        LastCheckUtc   = $lastCheck
        Installed      = $installed
        InstalledRead  = [bool]$history.Read
        InstalledSource = $history.Source
        Declarations   = [object[]]$declared.Active
        DeclarationsEnded = [string[]]$declared.Ended
        DeclarationSettings = $declared.Settings
        Refused        = $refusal
        Now            = [pscustomobject]@{ Answer = $answer; Rows = [object[]]$rows.ToArray() }
        Policy         = [pscustomobject]@{ Answer = $policyAnswer; Rows = [object[]]$policyRows.ToArray(); Policy = [object[]]$policy; PolicySource = $(if ($settingsRead) { $profilesPath }) }
        References     = [pscustomobject]$references
        Findings       = $findings.ToArray()
        Problems       = $problems.ToArray()
    }
}

function Get-ITMacUpdateFindingState {
    <#
    .SYNOPSIS
        The state of a fact finding about updates of macOS (Category MacUpdates), for Get-ITFactFindingState.
    .DESCRIPTION
        MUPD-001 is one snapshot at collection: still present. When it rests on the log alone, it cannot be told whether
        the declaration still applied. MUPD-003 is recovered when macOS took a declaration with a version after the last
        refusal; without one it cannot be told, because the log does not say that a policy was taken back.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Fact, [AllowNull()] $Facts)
    $updates = Get-ITPropertyValue $Facts 'Updates'
    if ([string](Get-ITPropertyValue $Fact 'Id') -ceq 'MUPD-001') {
        $seen = Get-ITPropertyValue $updates 'CapturedUtc'
        if ([string](Get-ITPropertyValue $Fact 'Confidence') -cne 'Confirmed') { return New-ITFactState -State 'cannotTell' -Why 'The declaration is from the log, and the package does not hold the declarations that applied at collection.' -FirstSeenUtc $seen -LastSeenUtc $seen -Occurrences 1 }
        return New-ITFactState -State 'stillPresent' -Why 'At collection the declaration applied, its time was past, and the Mac ran an older version. It is one snapshot, so an install since then does not show here.' -FirstSeenUtc $seen -LastSeenUtc $seen -Occurrences 1
    }
    $refused = Get-ITPropertyValue $updates 'Refused'
    if ($null -eq $refused) { return New-ITFactState -State 'cannotTell' -Why 'The facts hold no refused declaration, so the state of this finding cannot be told.' }
    if ($refused.TakenAfterUtc -is [datetime]) { return New-ITFactState -State 'recovered' -Why "macOS took a declaration for macOS $(Format-ITFoundValue $refused.TakenVersion 40) at $(Format-ITMacFindingTime $refused.TakenAfterUtc), after the last refusal." -FirstSeenUtc $refused.FirstUtc -LastSeenUtc $refused.LastUtc -Occurrences $refused.Count }
    New-ITFactState -State 'cannotTell' -Why 'The log holds no declaration that macOS took after the last refusal, and does not say whether the policy was changed or taken back.' -FirstSeenUtc $refused.FirstUtc -LastSeenUtc $refused.LastUtc -Occurrences $refused.Count
}
