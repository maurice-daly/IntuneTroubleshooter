function Get-ITBitLockerFact {
    <#
    .SYNOPSIS
        Whether BitLocker saved each drive's recovery key to Microsoft Entra ID, whether it is on, why it could not be turned
        on, and how each drive compares with the policy.
    .DESCRIPTION
        Reads Microsoft-Windows-BitLocker/BitLocker Management, from the package and from a collector ZIP in it. What an event
        or a code means is data: Data/Facts/BitLocker.json.

        For each drive, the events are taken in the order they were written:
        - Saving the key: the last of events 845 (saved) and 846 (not saved) decides. Neither is NoEvidence, never "saved":
          the log may have rolled over, or the drive was encrypted before it starts.
        - Turning BitLocker on: events 851, 853 and 854 (silent encryption failed) and 778 (the drive was returned to an
          unprotected state). When one follows a failed save of the key, with the same code or within a few minutes, it
          belongs to that failure (Linked), as Microsoft describes events 846, 778 and 851 together.

        No event says that a drive is encrypted. How the drives were when the device was read comes from bitlocker.json
        (Get-ITBitLockerState), which only a package collected on the device has. It gives drives without an event too, the
        step "Turn on BitLocker", and whether a failure is over (Add-ITBitLockerState). The policy settings come from the
        settings facts, so a package from Intune has them as well.

        Applied says whether Windows put the policy from Intune to work (Get-ITBitLockerApplied).

        Findings: one for a policy that was not put to work, one for each drive whose key was not saved, and one for each other reason BitLocker could not be turned on.
        One that a saved key follows, or for a drive that was protected when it was read, is Informational. Get-ITFactFindingState gives the state.

        The names of the event fields are not documented, so a drive and a code are also found by their form, and a drive
        that cannot be told is empty (Drive is null), never guessed. Key protector IDs, other IDs and anything with the form of
        a recovery password are left out of everything this function returns (ADR-0013).
    .PARAMETER Device
        The device facts (Facts.Device), for the Windows build: one code has a known cause on one build only.
    .PARAMETER Settings
        The settings facts (Get-ITAppliedSetting), for the BitLocker policy settings.
    .OUTPUTS
        IntuneTroubleshooter.BitLockerFacts: Evidence (Read, Partial or NoEvidence), Reason, Log, State (whether the
        drives were read: Evidence, Reason, ReadUtc, WithoutLetter), Policies, PolicyOthers, Applied, Drives, EndUtc, References, Findings,
        Problems. Evidence, Reason and Log are about the event log.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Session, [AllowNull()] $Device, [AllowNull()] $Settings)
    $problems = New-Object 'System.Collections.Generic.List[object]'
    $result = [ordered]@{
        PSTypeName = 'IntuneTroubleshooter.BitLockerFacts'
        Evidence = 'NoEvidence'; Reason = $null; Log = $null
        State = $null; Policies = [object[]]@(); PolicyOthers = [string[]]@(); Applied = $null; Drives = [object[]]@()
        EndUtc = $null; References = $null; Findings = [object[]]@(); Problems = [object[]]@()
    }
    $catalog = $null
    try { $catalog = Get-ITFactCatalog -Name BitLocker }
    catch {
        Add-ITFactProblem -List $problems -Area 'BitLocker' -Source 'Data/Facts/BitLocker.json' -Message (Get-ITErrorText $_)
        $result.Reason = 'The BitLocker data file could not be read.'
        $result.Problems = $problems.ToArray()
        return [pscustomobject]$result
    }
    $result.References = Get-ITPropertyValue $catalog 'references'

    $log = [ordered]@{ Label = [string]$catalog.log.label; Channel = [string]$catalog.log.channel; Present = $false; Read = $false; Records = 0; FirstUtc = $null; LastUtc = $null }
    $events = [object[]]@()
    $damaged = $false
    try {
        $found = Get-ITSourceData -Session $Session -Name $catalog.log.source
        $status = @(Get-ITSourceStatus -Session $Session -Name $catalog.log.source)[0]
        $log.Present = [bool]($null -ne $status -and $status.Present)
        if ($null -ne $status) {
            foreach ($text in $status.Errors) { $damaged = $true; Add-ITFactProblem -List $problems -Area 'BitLocker' -Source $log.Channel -Message $text }
            foreach ($text in $status.Warnings) { Add-ITFactProblem -List $problems -Area 'BitLocker' -Source $log.Channel -Message $text -Kind Unrecognised }
        }
        if ($log.Present) {
            # A file that could not be read gives no records and an error above.
            $log.Read = [bool]($found.Count -gt 0 -or -not $damaged)
            $events = [object[]]$found
            $log.Records = $found.Count
            foreach ($item in $found) {
                $time = $item.TimestampUtc
                if ($time -isnot [datetime]) { continue }
                if ($null -eq $log.FirstUtc -or $time -lt $log.FirstUtc) { $log.FirstUtc = $time }
                if ($null -eq $log.LastUtc -or $time -gt $log.LastUtc) { $log.LastUtc = $time }
            }
        }
    }
    catch { $damaged = $true; Add-ITFactProblem -List $problems -Area 'BitLocker' -Source $log.Channel -Message (Get-ITErrorText $_) }
    $result.Log = [pscustomobject]$log
    if (-not $log.Read) { $result.Reason = "$($log.Channel) $(if ($log.Present -or $damaged) { 'could not be read' } else { 'is not in the package' })." }
    elseif ($damaged) { $result.Evidence = 'Partial'; $result.Reason = "$($log.Channel) could be read only in part, so later events may be missing." }
    else { $result.Evidence = 'Read' }
    $result.EndUtc = $(if ($Session.PSObject.Properties['CollectedAtUtc'] -and $Session.CollectedAtUtc -is [datetime]) { $Session.CollectedAtUtc } else { $log.LastUtc })

    $state = [pscustomobject]@{ Evidence = 'NoEvidence'; Reason = 'How the drives are encrypted could not be read from the package.'; ReadUtc = $null; WithoutLetter = $null; File = $null; Drives = [object[]]@() }
    try { $state = Get-ITBitLockerState -Session $Session -Catalog $catalog -Problems $problems }
    catch { Add-ITFactProblem -List $problems -Area 'BitLocker' -Source ([string]$catalog.state.source) -Message (Get-ITErrorText $_) }
    $result.State = [pscustomobject]@{ Evidence = $state.Evidence; Reason = $state.Reason; ReadUtc = $state.ReadUtc; WithoutLetter = $state.WithoutLetter }
    $policy = [pscustomobject]@{ Rows = [object[]]@(); Others = [string[]]@() }
    try { $policy = Get-ITBitLockerPolicy -Settings $Settings -Catalog $catalog }
    catch { Add-ITFactProblem -List $problems -Area 'BitLocker' -Source 'Settings' -Message "The BitLocker policy settings could not be read: $(Get-ITErrorText $_)" }
    $result.Policies = [object[]]@($policy.Rows | ForEach-Object { [pscustomobject]@{ Setting = $_.Setting; Label = $_.Label; AppliesTo = $_.AppliesTo; Policy = $_.Policy; Source = $_.Source } })
    $result.PolicyOthers = [string[]]$policy.Others

    try {
        $drives = @(ConvertTo-ITBitLockerDrive -Events $events -Catalog $catalog -Letters @($state.Drives | ForEach-Object { $_.Drive }))
        Add-ITBitLockerState -Drives $drives -State $state -Policy $policy -Catalog $catalog
        $build = [string](Get-ITPropertyValue (Get-ITPropertyValue (Get-ITPropertyValue $Device 'Windows') 'Value') 'Build')
        $result.Findings = [object[]]@(foreach ($drive in $drives) { ConvertTo-ITBitLockerFinding -Drive $drive -Catalog $catalog -Build $build })
        $result.Applied = Get-ITBitLockerApplied -State $state -Settings $Settings -Drives $drives -Log $result.Log -Catalog $catalog
        $result.Findings = [object[]]@(@($result.Findings) + @(ConvertTo-ITBitLockerAppliedFinding -Applied $result.Applied -ReadUtc $state.ReadUtc -Catalog $catalog))
        # The findings hold the evidence; the facts keep what tells their state.
        foreach ($drive in $drives) {
            $drive.Failures = [object[]]@(foreach ($failure in $drive.Failures) {
                    $repeat = Measure-ITRepeat -Times $failure.Times -EndUtc $result.EndUtc
                    [pscustomobject]@{ Key = Get-ITBitLockerFindingKey -Drive $drive -Failure $failure; Code = $failure.Code; EventId = $failure.EventId; Count = $failure.Count; FirstUtc = $repeat.FirstUtc; LastUtc = $repeat.LastUtc; EveryMinutes = $repeat.EveryMinutes; Ongoing = $repeat.Ongoing; SavedUtc = $failure.SavedUtc; Further = $failure.Further; Protected = $failure.Protected; ReadUtc = $state.ReadUtc }
                })
        }
        $result.Drives = [object[]]$drives
    }
    catch { Add-ITFactProblem -List $problems -Area 'BitLocker' -Source $log.Channel -Message "The events could not be sorted by drive: $(Get-ITErrorText $_)" }
    $result.Problems = $problems.ToArray()
    [pscustomobject]$result
}

function Get-ITBitLockerVolume {
    <#
    .SYNOPSIS
        The drive an event is about, as 'C:', or nothing: from the fields the data file names, else the first value that is a
        drive letter and nothing else.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] $Fields, [Parameter(Mandatory)] $Catalog)
    if ($Fields -isnot [System.Collections.IDictionary]) { return }
    $form = '^\s*([A-Za-z]):\\?\s*$'
    foreach ($name in $Catalog.fields.drive) { if ($Fields.Contains($name) -and "$($Fields[$name])" -match $form) { return $Matches[1].ToUpperInvariant() + ':' } }
    foreach ($value in $Fields.Values) { if ("$value" -match $form) { return $Matches[1].ToUpperInvariant() + ':' } }
}

function Get-ITBitLockerCode {
    <#
    .SYNOPSIS
        The error code of an event, as 0x and eight digits, or nothing: from the fields the data file names, else the first
        value with the form of a failure code (0x80000000 and above in hexadecimal, or the same as a negative number). A
        plain large number counts only in a named field, or in one without a name.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] $Fields, [Parameter(Mandatory)] $Catalog)
    if ($Fields -isnot [System.Collections.IDictionary]) { return }
    $known = @($Catalog.fields.code)
    $names = @($known | Where-Object { $Fields.Contains($_) }) + @($Fields.Keys | Where-Object { $known -notcontains $_ })
    foreach ($name in $names) {
        $text = "$($Fields[$name])".Trim()
        $number = [long]0
        if ($text -match '^0x([0-9A-Fa-f]{8})$') { $number = [Convert]::ToInt64($Matches[1], 16) }
        elseif (-not [long]::TryParse($text, [Globalization.NumberStyles]::Integer, [Globalization.CultureInfo]::InvariantCulture, [ref] $number)) { continue }
        elseif ($number -lt 0) { if ($number -lt -2147483648L) { continue }; $number = $number -band 0xFFFFFFFFL }
        elseif ($known -notcontains $name -and "$name" -notmatch '^\d+$') { continue }
        if ($number -ge 0x80000000L -and $number -le 0xFFFFFFFFL) { return '0x{0:x8}' -f $number }
    }
}

function New-ITBitLockerEvidence {
    <#
    .SYNOPSIS
        The evidence of one event: what the event says in the words of the data file, then its fields, without key protector
        IDs, trace IDs and other IDs, and without anything that has the form of a recovery password (ADR-0013).
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Creates an in-memory object only.')]
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Entry)
    $evidence = New-ITEvidence -InputObject $Entry.Record
    $text = [string]$evidence.Excerpt
    # Eight groups of six digits, with or without something between them; an ID, with or without its hyphens.
    $text = $text -replace '(?<!\d)\d{6}(?:[^\w;=]{0,3}\d{6}){7}(?!\d)', '(left out: it looks like a recovery password)'
    $text = $text -replace '(?i)\{?\b[0-9a-f]{8}-?(?:[0-9a-f]{4}-?){3}[0-9a-f]{12}\b\}?', '(ID left out)'
    $text = $text -replace '^Event \d+:\s*', ''
    $evidence.Excerpt = Format-ITFoundValue "Event $($Entry.EventId), $($Entry.Text.Substring(0, 1).ToLowerInvariant() + $Entry.Text.Substring(1))$(if ($text) { ": $text" })" 400
    $evidence
}

function ConvertTo-ITBitLockerDrive {
    <#
    .SYNOPSIS
        The events of the log by drive (IntuneTroubleshooter.BitLockerDrive): whether the key was saved, why BitLocker could
        not be turned on, the two steps with their states, and the last records. Drives in order of their letter; events that name no
        drive last, with Drive empty. A drive of -Letters is there without an event too. State and Compare are for
        Add-ITBitLockerState.
    #>
    [CmdletBinding()]
    param([AllowEmptyCollection()][object[]] $Events = @(), [Parameter(Mandatory)] $Catalog, [AllowEmptyCollection()][string[]] $Letters = @())
    $definitions = @{}
    foreach ($entry in $Catalog.events) { $definitions[[int]$entry.id] = $entry }
    $codes = @{}
    foreach ($entry in $Catalog.codes) { $codes[[string]$entry.code] = $entry }
    $within = [double]$Catalog.togetherMinutes

    $all = New-Object 'System.Collections.Generic.List[object]'
    foreach ($record in $Events) {
        $id = $record.Data['EventID']
        if ($null -eq $id -or -not $definitions.ContainsKey([int]$id)) { continue }
        $fields = $(if ($record.Data.Contains('Fields')) { $record.Data['Fields'] })
        $definition = $definitions[[int]$id]
        $code = Get-ITBitLockerCode -Fields $fields -Catalog $Catalog
        $all.Add([pscustomobject]@{
                Order = $all.Count; EventId = [int]$id; Kind = [string]$definition.kind; Text = [string]$definition.text; Definition = $definition
                Drive = "$(Get-ITBitLockerVolume -Fields $fields -Catalog $Catalog)"; Code = $(if ($definition.kind -ne 'KeySaved') { $code })
                TimeUtc = $(if ($record.TimestampUtc -is [datetime]) { $record.TimestampUtc }); Linked = $false; Record = $record
            })
    }
    # A failure to turn BitLocker on that a failed save of the key explains. An event that names no drive takes the drive
    # of that save.
    foreach ($item in $all) {
        if ($item.Kind -ne 'SetupFailed' -and $item.Kind -ne 'Reverted') { continue }
        for ($i = $item.Order - 1; $i -ge 0; $i--) {
            $before = $all[$i]
            if ($before.Kind -ne 'KeyFailed' -or ($item.Drive -and $before.Drive -and $item.Drive -ne $before.Drive)) { continue }
            $near = $null -eq $item.TimeUtc -or $null -eq $before.TimeUtc -or [Math]::Abs(($item.TimeUtc - $before.TimeUtc).TotalMinutes) -le $within
            $same = $item.Code -and $item.Code -eq $before.Code
            if ($near -and ($same -or ($item.Kind -eq 'Reverted' -and (-not $item.Code -or -not $before.Code)))) {
                $item.Linked = $true
                if (-not $item.Drive) { $item.Drive = $before.Drive }
            }
            break
        }
    }

    $groups = @{}
    foreach ($item in $all) {
        if (-not $groups.ContainsKey($item.Drive)) { $groups[$item.Drive] = New-Object 'System.Collections.Generic.List[object]' }
        $groups[$item.Drive].Add($item)
    }
    foreach ($letter in $Letters) { if ($letter -and -not $groups.ContainsKey($letter)) { $groups[$letter] = New-Object 'System.Collections.Generic.List[object]' } }
    $names = [string[]]@($groups.Keys | Where-Object { $_ } | Sort-Object)
    if ($groups.ContainsKey('')) { $names += '' }
    foreach ($name in $names) {
        $set = $groups[$name]
        $key = @($set | Where-Object { $_.Kind -eq 'KeySaved' -or $_.Kind -eq 'KeyFailed' })
        $saved = @($key | Where-Object { $_.Kind -eq 'KeySaved' })
        $failed = @($key | Where-Object { $_.Kind -eq 'KeyFailed' })
        $lastKey = $(if ($key.Count) { $key[$key.Count - 1] })
        $lastSaved = $(if ($saved.Count) { $saved[$saved.Count - 1] })
        $lastFailed = $(if ($failed.Count) { $failed[$failed.Count - 1] })
        $setup = @($set | Where-Object { $_.Kind -eq 'SetupFailed' -or $_.Kind -eq 'Reverted' })
        $lastSetup = $(if ($setup.Count) { $setup[$setup.Count - 1] })
        # Whether a key was saved after the last failure to turn BitLocker on: that setup went further than the failure.
        $further = $null -ne $lastSetup -and $null -ne $lastSaved -and $lastSaved.Order -gt $lastSetup.Order
        $state = $(if ($null -eq $lastKey) { 'NoEvidence' } elseif ($lastKey.Kind -eq 'KeySaved') { 'Saved' } else { 'Failed' })
        $about = $(if ($state -eq 'Failed') { $lastFailed } elseif ($null -ne $lastSetup -and -not $further) { $lastSetup })
        $code = $(if ($null -ne $about) { $about.Code })
        $meaning = $(if ($code) { $codes[$code] })
        $times = @($set | Where-Object { $null -ne $_.TimeUtc } | ForEach-Object { $_.TimeUtc } | Sort-Object)
        $steps = foreach ($step in $Catalog.steps) {
            $part = @(if ($step.id -eq 'saveKey') { $key } else { $setup })
            $last = $(if ($part.Count) { $part[$part.Count - 1] })
            $stepState = 'noEvidence'
            if ($step.id -eq 'saveKey') { if ($state -eq 'Saved') { $stepState = $(if ($failed.Count) { 'completedAfterRetry' } else { 'completed' }) } elseif ($state -eq 'Failed') { $stepState = 'failed' } }
            elseif ($null -ne $last -and -not $further) { $stepState = 'failed' }
            $shown = $stepState -ne 'noEvidence'
            [pscustomobject]@{ Id = [string]$step.id; Label = [string]$step.label; State = $stepState; FirstUtc = $(if ($shown) { $last.TimeUtc }); LastUtc = $(if ($shown) { $last.TimeUtc }); Code = $(if ($stepState -eq 'failed') { $last.Code }); Note = $null }
        }
        $keep = [Math]::Min($set.Count, [int]$Catalog.maxRecords)
        [pscustomobject]@{
            PSTypeName     = 'IntuneTroubleshooter.BitLockerDrive'
            Drive          = $(if ($name) { $name })
            State          = $null
            Compare        = [object[]]@()
            KeyState       = $state
            KeyAttempts    = $key.Count
            KeyFailures    = $failed.Count
            KeySavedUtc    = $(if ($null -ne $lastSaved) { $lastSaved.TimeUtc })
            KeyFailedUtc   = $(if ($null -ne $lastFailed) { $lastFailed.TimeUtc })
            KeyUtc         = $(if ($null -ne $lastKey) { $lastKey.TimeUtc })
            SetupState     = $(if ($null -eq $lastSetup) { 'NoEvidence' } elseif ($further) { 'FailedBefore' } elseif (@($setup | Where-Object { $_.Kind -eq 'Reverted' -and $_.Order -gt $(if ($null -ne $lastSaved) { $lastSaved.Order } else { -1 }) }).Count) { 'Reverted' } else { 'Failed' })
            SetupFailures  = $setup.Count
            SetupUtc       = $(if ($null -ne $lastSetup) { $lastSetup.TimeUtc })
            SetupText      = $(if ($null -ne $lastSetup) { $lastSetup.Text })
            Code           = $code
            Name           = $(if ($null -ne $meaning) { Get-ITPropertyValue $meaning 'name' })
            Meaning        = $(if ($null -ne $meaning) { [string]$meaning.meaning } elseif ($null -ne $about -and -not $code) { Get-ITPropertyValue $about.Definition 'meaning' })
            FirstUtc       = $(if ($times.Count) { $times[0] })
            LastUtc        = $(if ($times.Count) { $times[$times.Count - 1] })
            Steps          = [object[]]@($steps)
            Records        = [object[]]@(for ($i = $set.Count - $keep; $i -lt $set.Count; $i++) { New-ITBitLockerEvidence -Entry $set[$i] })
            RecordsOmitted = $set.Count - $keep
            Failures       = [object[]]@(ConvertTo-ITBitLockerFailure -Set $set -Codes $codes)
        }
    }
}

function ConvertTo-ITBitLockerFailure {
    <#
    .SYNOPSIS
        What failed on one drive, one entry for each finding: 'key' when the last attempt to save the key failed, and
        'setup|<code or event>' for each other reason BitLocker could not be turned on.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyCollection()] $Set, [Parameter(Mandatory)][hashtable] $Codes)
    $lastSaved = -1
    $savedUtc = $null
    foreach ($item in $Set) { if ($item.Kind -eq 'KeySaved') { $lastSaved = $item.Order; $savedUtc = $item.TimeUtc } }
    $open = New-Object 'System.Collections.Generic.List[object]'
    $reasons = [ordered]@{}
    foreach ($item in $Set) {
        if ($item.Kind -eq 'KeySaved') { continue }
        if ($item.Kind -eq 'KeyFailed' -or $item.Linked) { if ($item.Order -gt $lastSaved) { $open.Add($item) }; continue }
        $reason = 'setup|' + $(if ($item.Code) { $item.Code } else { "event $($item.EventId)" })
        if (-not $reasons.Contains($reason)) { $reasons[$reason] = New-Object 'System.Collections.Generic.List[object]' }
        $reasons[$reason].Add($item)
    }
    $make = {
        param([string] $Id, $Items, $Main, [bool] $Further)
        $times = [datetime[]]@(foreach ($item in $Items) { if ($item.Kind -eq $Main.Kind -and $null -ne $item.TimeUtc) { $item.TimeUtc } })
        [pscustomobject]@{
            Id = $Id; Code = $Main.Code; EventId = $Main.EventId; Count = @($Items | Where-Object { $_.Kind -eq $Main.Kind }).Count; Times = $times
            SavedUtc = $savedUtc; EverSaved = $lastSaved -ge 0; Further = $Further; Protected = $null
            Reverted = @($Items | Where-Object { $_.Kind -eq 'Reverted' }).Count -gt 0
            Stopped = @($Items | Where-Object { $_.Kind -eq 'SetupFailed' }).Count -gt 0
            Evidence = [object[]]@($Items | Select-Object -Last 4 | ForEach-Object { New-ITBitLockerEvidence -Entry $_ })
            Meaning = $(if ($Main.Code) { $Codes[$Main.Code] }); Definition = $Main.Definition
        }
    }
    $main = $null
    foreach ($item in $open) { if ($item.Kind -eq 'KeyFailed') { $main = $item } }
    if ($null -ne $main) { & $make 'key' $open $main $false }
    foreach ($reason in $reasons.Keys) { $items = $reasons[$reason]; & $make $reason $items $items[$items.Count - 1] ($lastSaved -gt $items[$items.Count - 1].Order) }
}

function ConvertTo-ITBitLockerFinding {
    <#
    .SYNOPSIS
        The fact findings of one drive. InstanceKey is '<drive>|<failure>' (Get-ITBitLockerFindingKey), by which
        Get-ITFactFindingState finds the failure again.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Drive, [Parameter(Mandatory)] $Catalog, [string] $Build)
    $culture = [Globalization.CultureInfo]::InvariantCulture
    $where = $(if ($Drive.Drive) { "drive $($Drive.Drive)" } else { 'a drive the log does not name' })
    foreach ($failure in $Drive.Failures) {
        $isKey = $failure.Id -eq 'key'
        $rule = $(if ($isKey) { $Catalog.findings.key } else { $Catalog.findings.setup })
        $known = $failure.Meaning
        $meaning = $(if ($null -ne $known) { [string]$known.meaning } elseif (-not $failure.Code) { [string](Get-ITPropertyValue $failure.Definition 'meaning') })
        $short = $(if ($null -ne $known) { [string]$known.short })
        $action = $(if ($null -ne $known) { [string](Get-ITPropertyValue $known 'action') } elseif (-not $isKey) { [string](Get-ITPropertyValue $failure.Definition 'action') })
        # A cause Microsoft knows on one Windows build only is offered on that build.
        $only = $(if ($null -ne $known) { Get-ITPropertyValue $known 'build' })
        if ($null -ne $only -and $Build -match "(?<!\d)$($only.number)(?!\d)") { $meaning = "$meaning $($only.meaning)"; $action = [string]$only.action }
        $last = $(if ($failure.Times.Count) { ' at ' + $failure.Times[$failure.Times.Count - 1].ToString('yyyy-MM-dd HH:mm:ss', $culture) + ' UTC' })
        $codeText = $(if ($failure.Code) { " ($($failure.Code)$(if ($short) { ": $($short.TrimEnd('.').Substring(0, 1).ToLowerInvariant() + $short.TrimEnd('.').Substring(1))" }))" })
        if ($isKey) {
            $title = "The BitLocker recovery key of $where was not saved to Microsoft Entra ID$codeText"
            $summary = "$(if ($failure.Count -eq 1) { 'The attempt' } else { "The last $($failure.Count) attempts" }) to save the recovery key of $where to Microsoft Entra ID failed$(if ($last) { ",$(if ($failure.Count -gt 1) { ' the last' })$last" }), and the log has no success after that."
            if ($failure.EverSaved) { $summary += " A key was saved before that$(if ($null -ne $failure.SavedUtc) { ', at ' + $failure.SavedUtc.ToString('yyyy-MM-dd HH:mm:ss', $culture) + ' UTC' }), so an older key may be there." }
            if ($failure.Reverted) { $summary += ' Windows then returned the drive to an unprotected state, so BitLocker did not protect it at that time.' }
            elseif ($failure.Stopped) { $summary += ' Silent encryption then failed with the same code.' }
            if (-not $failure.Reverted) { $summary += ' If Windows ever asks for the recovery key of this drive, you may not have one.' }
            $actions = @($rule.actions.look; $action; $rule.actions.save; $(if (-not $failure.Reverted) { $rule.actions.careful }))
            if ($failure.Reverted) { $actions = @($action; 'Then sync the device, and check in the BitLocker Management log that event 845 (the key was saved) follows.'; $rule.actions.look) }
        }
        else {
            $because = $(if ($failure.Code) { $codeText } else { ": $($failure.Definition.short)" })
            $title = "BitLocker could not be turned on for $where$because"
            $summary = "$($failure.Definition.text). The log has this $(if ($failure.Count -eq 1) { 'once' } else { "$($failure.Count) times" })$(if ($last) { ",$(if ($failure.Count -gt 1) { ' the last' })$last" })."
            if (-not $Drive.Drive) { $summary += ' The event does not name the drive.' }
            if ($failure.Further) { $summary += ' A recovery key was saved after that, so the setup of BitLocker went further.' }
            if ($failure.Protected -eq $true) { $summary += $(if ($Drive.Drive) { ' The drive was encrypted and protected when it was read, so BitLocker was turned on after this.' } else { ' Every drive of the device was encrypted and protected when it was read, so BitLocker was turned on after this.' }) }
            elseif ($failure.Protected -eq $false) { $summary += ' The drive was still not encrypted when it was read.' }
            $actions = @($action)
        }
        $references = @(foreach ($name in @($(if ($null -ne $known) { $known.reference }), $failure.Definition.reference) + @($rule.references) | Select-Object -Unique) {
                $reference = $(if ($name) { Get-ITPropertyValue $Catalog.references $name })
                if ($null -ne $reference) { [pscustomobject]@{ title = [string]$reference.title; url = [string]$reference.url } }
            })
        $reasonId = $(if ($isKey) { '' } else { '.' + ($failure.Id.Substring(6) -replace '^event ', 'Event' -replace '[^\w]', '') })
        [pscustomobject]@{
            PSTypeName      = 'IntuneTroubleshooter.FactFinding'
            Id              = "BitLocker.$($rule.id)$reasonId.$(if ($Drive.Drive) { $Drive.Drive.Substring(0, 1) } else { 'NoDrive' })"
            Category        = 'BitLocker'
            Title           = $title
            Severity        = $(if ($failure.Protected -eq $true -or ($failure.Further -and $failure.Protected -ne $false)) { 'Informational' } else { [string]$rule.severity })
            Confidence      = [string]$rule.confidence
            Summary         = $summary
            Cause           = $(if ($meaning) { "$(if ($null -ne $known -and $known.name) { "$($known.name): " })$meaning" })
            Mark            = $(if ($meaning) { 'Documented' })
            Recommendations = [string[]]@($actions | Where-Object { $_ })
            References      = $references
            Evidence        = $failure.Evidence
            Setting         = $null
            InstanceKey     = Get-ITBitLockerFindingKey -Drive $Drive -Failure $failure
            Subject         = $(if ($Drive.Drive) { "Drive $($Drive.Drive)" } else { 'Drive not named in the log' })
            Problem         = New-ITFindingProblem ([string]$rule.title) ([string]$rule.many)
            ErrorCode       = New-ITFindingCode -Code $failure.Code -Name $(if ($null -ne $known) { $known.name }) -Meaning $(if ($null -ne $known) { $meaning }) -Short $short
        }
    }
}

function Get-ITBitLockerFindingKey {
    <#
    .SYNOPSIS
        '<drive>|key' or '<drive>|setup|<code or event>'; the drive is '?' when the log does not name it.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] $Drive, [Parameter(Mandatory)] $Failure)
    "$(if ($Drive.Drive) { $Drive.Drive } else { '?' })|$($Failure.Id)"
}
