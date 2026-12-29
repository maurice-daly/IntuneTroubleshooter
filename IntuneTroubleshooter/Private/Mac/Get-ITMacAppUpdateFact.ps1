function Get-ITMacAppUpdateFact {
    <#
    .SYNOPSIS
        What a Mac package says about the Microsoft apps on the Mac and how Microsoft AutoUpdate updates them, beside
        the update flow: each app with its version, the last look for updates, and what policy asks for.
    .DESCRIPTION
        Apps are those in commands/apps.txt that AutoUpdate knows. What became of their updates comes from the flow, so
        Add-ITMacAppUpdateProgress adds it afterwards, with the Answer.

        Policy has Answer and Rows for the page, as the other cards do. The settings are those of the installed
        profiles (-Settings) for com.microsoft.autoupdate2. A setting no profile holds shows Microsoft's default; a
        user can set it on the Mac, so the row says so. What the log shows (how it checks, that it holds
        deadlines) is said beside it, and never taken for a policy.

        It makes no findings: those are the flow's (Get-ITMacAppUpdateFinding).

        Evidence: Read, Partial (Reason names what is missing) or NoEvidence.
    .OUTPUTS
        IntuneTroubleshooter.MacAppUpdates.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Session, $Settings)
    $problems = New-Object 'System.Collections.Generic.List[object]'
    $missing = New-Object 'System.Collections.Generic.List[string]'
    $catalog = Get-ITFactCatalog -Name AppUpdatesMac
    $defaults = Get-ITPropertyValue $catalog 'defaults'
    $references = [ordered]@{}
    foreach ($property in (Get-ITPropertyValue $catalog 'references').PSObject.Properties) { $references[$property.Name] = [pscustomobject]@{ PSTypeName = 'IntuneTroubleshooter.Reference'; Title = [string]$property.Value.title; Url = [string]$property.Value.url } }
    $row = { param([string] $Id, [string] $Label, [string] $State, [string] $Text, [string] $Detail, [string] $Source) [pscustomobject]@{ Id = $Id; Label = $Label; State = $State; Text = $Text; Detail = $(if ($Detail) { $Detail }); Source = $(if ($Source) { $Source }) } }

    $installed = Get-ITMacMicrosoftApp -Session $Session
    if ($installed.Error) { Add-ITFactProblem -List $problems -Area 'AppUpdates' -Source $installed.Path -Message $installed.Error }
    if ($installed.Odd) { Add-ITFactProblem -List $problems -Area 'AppUpdates' -Source $installed.Path -Kind Unrecognised -Message "$($installed.Odd) line(s) of the list of apps are not in the form this module reads and were left out, so an app may be missing." }
    if (-not $installed.Read) { $missing.Add('the list of apps') }
    $look = Get-ITMacAppUpdateLook -Session $Session
    if (-not $look.Read) { $missing.Add("the log of Microsoft AutoUpdate, which shows when an app was updated and why an update failed ($(([string]$look.Reason).TrimEnd('.'))$(if ($look.Reason -like 'The package has no *') { '; collector 0.1.5 and later collect it' }))") }
    $order = @((Get-ITPropertyValue $catalog 'apps') | ForEach-Object { [string](Get-ITPropertyValue $_ 'id') })
    $apps = @(foreach ($app in $installed.Apps) {
            [pscustomobject]@{
                AppId = $app.AppId; Name = $app.Name; BundleId = $app.BundleId; Version = $app.Version; Build = $app.Build; AppStore = $app.AppStore; Order = [array]::IndexOf($order, $app.AppId)
                UpdatedUtc = $null; UpdatedBasis = $null; ChangedUtc = $app.ChangedUtc; DeadlineUtc = $null; Update = $null; UpdateKey = $null; State = 'neu'; Text = 'Not known'; Detail = $null
            }
        })
    $apps = @($apps | Sort-Object Order | Select-Object -Property * -ExcludeProperty Order)

    # ---- policy ----
    $settingsRead = $null -ne $Settings -and $Settings.Evidence -eq 'Read'
    $domain = [string](Get-ITPropertyValue $catalog 'payload')
    $profilesPath = "$($Session.MacPrefix)commands/profiles.json"
    $held = @{}
    if ($settingsRead) { foreach ($entry in @($Settings.Settings)) { if ([string]$entry.Area -ceq $domain) { $held[[string]$entry.Setting] = @($held[[string]$entry.Setting] | Where-Object { $null -ne $_ }) + $entry } } }
    else { $missing.Add('the installed profiles') }
    # One setting as the profiles have it: State is None, NotCollected, Differs or Set.
    $setting = {
        param([string] $Name)
        $found = @($held[$Name] | Where-Object { $null -ne $_ })
        if ($found.Count -eq 0) { return [pscustomobject]@{ State = 'None'; Value = $null; Profile = $null } }
        $profileText = @($found | ForEach-Object { Format-ITFoundValue ([string]$_.Profile) 100 } | Select-Object -Unique) -join ', '
        if (@($found | Where-Object { -not $_.ValueCollected }).Count) { return [pscustomobject]@{ State = 'NotCollected'; Value = $null; Profile = $profileText } }
        $values = @($found | ForEach-Object { [string]$_.ValueDisplay } | Select-Object -Unique)
        # A profile can hold the setting with nothing in it. That is said as it is: it is neither a value nor "not set".
        $shown = @($values | ForEach-Object { if ($_.Trim()) { $_ } else { '(empty)' } }) -join ' / '
        [pscustomobject]@{ State = $(if ($values.Count -gt 1) { 'Differs' } else { 'Set' }); Value = $shown; Profile = $profileText }
    }
    $rows = New-Object 'System.Collections.Generic.List[object]'
    $unset = 'No installed profile sets it. This is Microsoft''s default; a user can choose another on the Mac.'
    # A setting with a list of values Microsoft documents: the text, its meaning, and where it is from.
    $worded = {
        param([string] $Id, [string] $Label, $Held, [string] $Default, $Words, $OldWords, [string] $Seen)
        if (-not $settingsRead) { return & $row $Id $Label 'neu' 'Not known' "The settings of the installed profiles could not be read.$Seen" $profilesPath }
        switch ($Held.State) {
            'None' { return & $row $Id $Label 'neu' $Default "$([string](Get-ITPropertyValue $Words $Default)) $unset$Seen" $profilesPath }
            'NotCollected' { return & $row $Id $Label 'neu' 'Set, value not collected' "Set by $($Held.Profile). The collector that made this package did not keep the value.$Seen" $profilesPath }
            'Differs' { return & $row $Id $Label 'warn' (Format-ITFoundValue $Held.Value 100) "Profiles set different values: $($Held.Profile).$Seen" $profilesPath }
        }
        $value = $Held.Value
        $meaning = [string](Get-ITPropertyValue $Words $value)
        $new = [string](Get-ITPropertyValue $OldWords $value)
        if (-not $meaning) { $meaning = $(if ($new) { "An older name for $new. $([string](Get-ITPropertyValue $Words $new))" } else { 'This is not a value Microsoft documents.' }) }
        $state = $(if ($Id -eq 'how' -and $value -ceq 'Manual') { 'warn' } elseif (-not (Get-ITPropertyValue $Words $value) -and -not $new) { 'warn' } else { 'neu' })
        & $row $Id $Label $state (Format-ITFoundValue $value 60) "$meaning Set by $($Held.Profile).$Seen" $profilesPath
    }
    $channel = & $setting 'ChannelName'
    $how = & $setting 'HowToCheck'
    $rows.Add((& $worded 'channel' 'Update channel' $channel ([string](Get-ITPropertyValue $defaults 'channel')) (Get-ITPropertyValue $catalog 'channels') (Get-ITPropertyValue $catalog 'oldChannels') $(if ($look.Channel) { " The latest update in AutoUpdate's log is from the channel $(Format-ITFoundValue $look.Channel 40)." })))
    $rows.Add((& $worded 'how' 'How it updates' $how ([string](Get-ITPropertyValue $defaults 'how')) (Get-ITPropertyValue $catalog 'how') (Get-ITPropertyValue $catalog 'oldHow') $(if ($look.HowToCheck) { " AutoUpdate's log shows $(Format-ITFoundValue $look.HowToCheck 40) in use." })))
    $interval = & $setting 'UpdateCheckInterval'
    if ($interval.State -eq 'Set' -and $interval.Value -match '^[0-9]{1,7}$') { $rows.Add((& $row 'interval' 'Time between two looks' 'neu' "$([Math]::Round([int]$interval.Value / 60, 1).ToString([System.Globalization.CultureInfo]::InvariantCulture)) hours" "$($interval.Value) minutes. Set by $($interval.Profile)." $profilesPath)) }
    elseif ($interval.State -ne 'None') { $rows.Add((& $row 'interval' 'Time between two looks' 'neu' $(if ($interval.State -eq 'NotCollected') { 'Set, value not collected' } else { Format-ITFoundValue $interval.Value 60 }) "Set by $($interval.Profile)." $profilesPath)) }
    $server = & $setting 'ManifestServer'
    if ($server.State -ne 'None') { $rows.Add((& $row 'server' 'Server for updates' 'neu' $(if ($server.State -eq 'NotCollected') { 'Set, address not collected' } else { Format-ITFoundValue $server.Value 100 }) "The organization's own server instead of Microsoft's. Set by $($server.Profile)." $profilesPath)) }

    $days = & $setting 'UpdateDeadline.DaysBeforeForcedQuit'
    $deadlineWords = 'At the deadline AutoUpdate closes the app if it is open, and installs the update.'
    if (-not $settingsRead) { $rows.Add((& $row 'deadline' 'Deadline for updates' 'neu' 'Not known' 'The settings of the installed profiles could not be read.' $profilesPath)) }
    elseif ($days.State -eq 'Set' -and $days.Value -match '^[0-9]{1,4}$') { $rows.Add((& $row 'deadline' 'Deadline for updates' 'neu' $(if ([int]$days.Value -eq 1) { '1 day' } else { "$($days.Value) days" }) "Counted from when AutoUpdate finds the update. $deadlineWords Set by $($days.Profile)." $profilesPath)) }
    elseif ($days.State -ne 'None') { $rows.Add((& $row 'deadline' 'Deadline for updates' $(if ($days.State -eq 'Differs') { 'warn' } else { 'neu' }) $(if ($days.State -eq 'NotCollected') { 'Set, value not collected' } else { Format-ITFoundValue $days.Value 60 }) "$deadlineWords Set by $($days.Profile)." $profilesPath)) }
    elseif ($look.EverDeadline) { $rows.Add((& $row 'deadline' 'Deadline for updates' 'neu' 'Not set by a profile' "AutoUpdate's log shows deadlines all the same. Where they come from is not in the package. $deadlineWords" $look.Path)) }
    else { $rows.Add((& $row 'deadline' 'Deadline for updates' 'neu' 'None' 'No installed profile sets one, so an app that stays open can keep its old version.' $profilesPath)) }
    $count = & $setting 'UpdateDeadline.FinalCountDown'
    if ($count.State -eq 'Set' -and $count.Value -match '^[0-9]{1,5}$') { $rows.Add((& $row 'countdown' 'Last warning before the app closes' 'neu' "$($count.Value) minutes" "Set by $($count.Profile)." $profilesPath)) }

    $deadlineRow = @($rows | Where-Object { $_.Id -eq 'deadline' })[0]
    $answer = $(if (-not $settingsRead) { 'The package does not show how Microsoft AutoUpdate is set.' }
        elseif ($held.Count -eq 0) { 'No installed profile sets how Microsoft AutoUpdate works.' }
        else { "Profiles set how Microsoft AutoUpdate works. Deadline for updates: $($deadlineRow.Text.Substring(0, 1).ToLowerInvariant() + $deadlineRow.Text.Substring(1))." })

    $evidence = $(if (-not $installed.Read -and -not $look.Read) { 'NoEvidence' } elseif ($missing.Count) { 'Partial' } else { 'Read' })
    [pscustomobject]@{
        PSTypeName   = 'IntuneTroubleshooter.MacAppUpdates'
        Evidence     = $evidence
        Reason       = $(if ($evidence -ne 'Read') { "Not in the package: $($missing -join '; ')." })
        LogRead      = [bool]$look.Read
        LogFirstUtc  = $look.FirstUtc
        LogLastUtc   = $look.LastUtc
        LastCheckUtc = $look.CheckUtc
        Answer       = $null
        Apps         = [object[]]$apps
        AppsSource   = $installed.Path
        LogSource    = $(if ($look.Read) { $look.Path })
        Policy       = [pscustomobject]@{ Answer = $answer; Rows = [object[]]$rows.ToArray() }
        References   = [pscustomobject]$references
        Problems     = $problems.ToArray()
    }
}

function Add-ITMacAppUpdateProgress {
    <#
    .SYNOPSIS
        Adds to each Microsoft app of the facts what the flow found: when it was last updated, the update that waits or
        fails, and one line that says how all of them stand (Answer).
    .DESCRIPTION
        UpdatedUtc is when the log shows the app replaced (UpdatedBasis Log). Without such a record it is the date of the
        app's folder (Folder), which other things can change too.

        An app AutoUpdate has said nothing about is 'Not known', never up to date. An app from the App Store is updated
        there, so AutoUpdate's log says nothing about it.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Changes in-memory objects only.')]
    [CmdletBinding()]
    param([Parameter(Mandatory)] $AppUpdates, [Parameter(Mandatory)] $Session, [AllowEmptyCollection()][object[]] $Instance = @())
    $look = Get-ITMacAppUpdateLook -Session $Session
    $checked = $(if ($look.CheckUtc -is [datetime]) { Format-ITMacFindingTime $look.CheckUtc })
    $counts = @{ waits = 0; bad = 0; ok = 0; named = 0; unknown = 0; store = 0 }
    foreach ($app in $AppUpdates.Apps) {
        $own = @($Instance | Where-Object { $null -ne $_ -and $_.Extra['AppId'] -ceq $app.AppId })
        foreach ($update in $own) {
            if ($null -eq $update.Deciding -or $update.Outcome -ne 'Installed') { continue }
            foreach ($step in $update.Deciding.Steps) {
                if ($step.Id -eq 'replace' -and $step.State -in 'completed', 'completedAfterRetry') {
                    foreach ($hit in $step.Hits) { if ($hit.Item.M.PatternId -ne 'maup.now' -and $hit.Item.M.TimeUtc -is [datetime] -and ($null -eq $app.UpdatedUtc -or $hit.Item.M.TimeUtc -gt $app.UpdatedUtc)) { $app.UpdatedUtc = $hit.Item.M.TimeUtc; $app.UpdatedBasis = 'Log' } }
                }
            }
        }
        # The log's record counts only for the version that is installed: an app can be updated by other means after it.
        $newest = $(if ($own.Count) { $own[$own.Count - 1] })
        if ($app.UpdatedBasis -eq 'Log' -and $app.ChangedUtc -is [datetime] -and ($app.ChangedUtc - $app.UpdatedUtc).TotalMinutes -gt 60) { $app.UpdatedUtc = $null; $app.UpdatedBasis = $null }
        if ($null -eq $app.UpdatedUtc -and $app.ChangedUtc -is [datetime]) { $app.UpdatedUtc = $app.ChangedUtc; $app.UpdatedBasis = 'Folder' }

        $open = $null -ne $newest -and $newest.Outcome -in 'Failed', 'Overdue', 'Waiting', 'InProgress' -and [string]$newest.Presence -cne 'earlier'
        if ($open) {
            $app.Update = [string]$newest.Label
            $app.UpdateKey = [string]$newest.Key
            $app.DeadlineUtc = $newest.Extra['ActiveDeadlineUtc']
            $app.Detail = [string]$newest.PresenceWhy
            switch ($newest.Outcome) {
                'Failed' { $app.State = 'bad'; $app.Text = 'Update fails'; $counts.bad++ }
                'Overdue' { $app.State = 'bad'; $app.Text = 'Past its deadline'; $counts.bad++ }
                'InProgress' { $app.Text = 'Being updated'; $counts.waits++ }
                default { $app.Text = $(if ($newest.PresenceLabel) { [string]$newest.PresenceLabel } else { 'Not installed yet' }); $counts.waits++ }
            }
            continue
        }
        if ($app.AppStore -eq $true) { $app.Text = 'Updated by the App Store'; $app.Detail = 'The package has no record of those updates.'; $counts.store++; continue }
        $none = $look.NoUpdate[$app.AppId]
        if ($look.Read -and $none -is [datetime] -and $look.CheckUtc -is [datetime] -and [Math]::Abs(($look.CheckUtc - $none).TotalMinutes) -le 60) { $app.State = 'ok'; $app.Text = 'No newer version found'; $app.Detail = 'At AutoUpdate''s last look.'; $counts.ok++ }
        elseif ($null -ne $newest) { $app.Text = 'No update waits'; $app.Detail = $(if ($checked) { 'AutoUpdate''s last look names no update for it.' } else { 'AutoUpdate''s log names no newer update for it.' }); $counts.named++ }
        else { $app.Detail = $(if ($look.Read) { 'AutoUpdate''s log says nothing about it.' } else { 'The package has no log of Microsoft AutoUpdate.' }); $counts.unknown++ }
    }
    $parts = New-Object 'System.Collections.Generic.List[string]'
    $say = { param([int] $Number, [string] $One, [string] $Many) if ($Number) { $parts.Add("$Number $(if ($Number -eq 1) { $One } else { $Many })") } }
    & $say $counts.bad 'has an update that fails or is past its deadline' 'have an update that fails or is past its deadline'
    & $say $counts.waits 'has an update that is not installed yet' 'have an update that is not installed yet'
    & $say ($counts.ok + $counts.named) 'has no update waiting' 'have no update waiting'
    & $say $counts.store 'comes from the App Store' 'come from the App Store'
    & $say $counts.unknown 'is not in the log' 'are not in the log'
    $AppUpdates.Answer = $(
        if ($AppUpdates.Apps.Count -eq 0) { $(if ($AppUpdates.Evidence -eq 'NoEvidence') { 'The package does not show which Microsoft apps are on the Mac.' } else { 'No Microsoft app that Microsoft AutoUpdate looks after was found on the Mac.' }) }
        elseif (-not $look.Read) { "$($AppUpdates.Apps.Count) Microsoft apps are on the Mac. Whether an update waits is not known, because the package has no log of Microsoft AutoUpdate." }
        else { "$(if ($checked) { "Microsoft AutoUpdate last looked for updates $checked. " })$(if ($parts.Count) { "Of $($AppUpdates.Apps.Count) Microsoft apps on the Mac, $($parts -join ', ')." } else { "$($AppUpdates.Apps.Count) Microsoft apps are on the Mac; the log does not say whether a newer version waits." })" })
}
