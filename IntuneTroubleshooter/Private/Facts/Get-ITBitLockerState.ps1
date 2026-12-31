function Get-ITBitLockerState {
    <#
    .SYNOPSIS
        How BitLocker protected each drive when the device was read, from bitlocker.json (Get-ITLocalBitLocker).
    .DESCRIPTION
        The event log says what happened, not how a drive is now. This does, for a package collected on the device in an
        elevated session. A package from Intune does not hold it, and then Reason says so.

        State of a drive, from Windows' conversion and protection status (the meaning is documented by Microsoft):
        - On: encrypted, and its key is protected.
        - ProtectionOff: encrypted, but the key is not protected (suspended, or the setup did not finish).
        - NotEncrypted, Encrypting, Decrypting, Paused.
        - Unknown: Windows could not tell (a locked drive), the value could not be read, or it is one this version does not know.

        A removable drive is left out unless BitLocker is on for it: a USB stick that is not encrypted is not a problem here.
    .OUTPUTS
        An object with Evidence (Read, Partial or NoEvidence), Reason, ReadUtc, WithoutLetter, File (what the reader
        returned, for Get-ITBitLockerApplied) and Drives
        (IntuneTroubleshooter.BitLockerVolumeState: Drive, Type, State, Text, Say, Percentage, UsedSpaceOnly, MethodId,
        Method, Protectors (Type, Label, Count), Errors).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Session, [Parameter(Mandatory)] $Catalog, [Parameter(Mandatory)] $Problems)
    $result = [pscustomobject]@{ Evidence = 'NoEvidence'; Reason = $null; ReadUtc = $null; WithoutLetter = $null; File = $null; Drives = [object[]]@() }
    $words = $Catalog.state
    $source = [string]$words.source
    $file = $null
    $failed = $false
    try {
        $read = Get-ITSourceData -Session $Session -Name $source
        foreach ($item in $read) { if ($null -ne $item) { $file = $item } }
        $status = Get-ITSourceStatus -Session $Session -Name $source | Select-Object -First 1
        if ($null -ne $status) {
            foreach ($text in $status.Errors) { $failed = $true; Add-ITFactProblem -List $Problems -Area 'BitLocker' -Source $source -Message $text }
            foreach ($text in $status.Warnings) { Add-ITFactProblem -List $Problems -Area 'BitLocker' -Source $source -Message $text -Kind Unrecognised }
        }
    }
    catch { $failed = $true; Add-ITFactProblem -List $Problems -Area 'BitLocker' -Source $source -Message (Get-ITErrorText $_) }
    if ($null -eq $file) {
        $recorded = $(if ($Session.PSObject.Properties['LocalCollection']) { Get-ITPropertyValue $Session.LocalCollection 'BitLocker' })
        $result.Reason = $(if ($failed) { 'How the drives are encrypted could not be read from the package.' }
            elseif ($recorded) { "The package does not say how the drives are encrypted. The local collection recorded: $recorded" }
            else { [string]$words.missing })
        return $result
    }
    $result.ReadUtc = $file.CapturedUtc
    $result.File = $file
    if ($null -ne $file.Volumes.Error) {
        $result.Reason = "$($words.failed) Windows said: $($file.Volumes.Error)"
        return $result
    }
    $result.WithoutLetter = $file.Volumes.WithoutLetter
    $partly = $false
    $unknown = { param([string] $What, $Value, [string] $Drive) Add-ITFactProblem -List $Problems -Area 'BitLocker' -Source $source -Message "Drive $($Drive): the $What '$Value' is not one this module version knows." -Kind Unrecognised }
    $result.Drives = [object[]]@(foreach ($item in $file.Volumes.Items) {
            # A type that was not read (null) has no name to look up: the drive is listed without one, as with its other values.
            $type = $(if ($null -ne $item.Type) { [string](Get-ITPropertyValue $words.types "$($item.Type)") })
            if (-not $type -and $null -ne $item.Type) { & $unknown 'type' $item.Type $item.Drive }
            $state = 'Unknown'
            switch ($item.Conversion) {
                0 { $state = 'NotEncrypted' }
                1 { if ($item.Protection -eq 1) { $state = 'On' } elseif ($item.Protection -eq 0) { $state = 'ProtectionOff' } }
                2 { $state = 'Encrypting' }
                3 { $state = 'Decrypting' }
                4 { $state = 'Paused' }
                5 { $state = 'Paused' }
                default { if ($null -ne $item.Conversion) { & $unknown 'conversion status' $item.Conversion $item.Drive } }
            }
            if ($type -eq 'Removable' -and $state -ne 'On') { continue }
            if ($item.Errors.Count) { $partly = $true }
            $method = $(if ($null -ne $item.Method -and $item.Method -ne -1) {
                    $name = [string](Get-ITPropertyValue $words.methods "$($item.Method)")
                    if ($name) { $name } else { & $unknown 'encryption method' $item.Method $item.Drive; "Unrecognised ($($item.Method))" }
                })
            $protectors = $(if ($null -ne $item.Protectors) {
                    , [object[]]@(foreach ($id in @($item.Protectors.Keys | Sort-Object)) {
                            $label = [string](Get-ITPropertyValue $words.protectors "$id")
                            if (-not $label) { & $unknown 'key protector type' $id $item.Drive; $label = "Unrecognised (type $id)" }
                            [pscustomobject]@{ Type = [int]$id; Label = $label; Count = $item.Protectors[$id] }
                        })
                })
            [pscustomobject]@{
                PSTypeName    = 'IntuneTroubleshooter.BitLockerVolumeState'
                Drive         = $item.Drive
                Type          = $(if ($type) { $type })
                State         = $state
                Text          = [string](Get-ITPropertyValue $words.states $state).text
                Say           = [string](Get-ITPropertyValue $words.states $state).say
                Percentage    = $item.Percentage
                # Only a drive that is encrypted, or being so, has a type of encryption.
                UsedSpaceOnly = $(if ($null -ne $item.Flags -and $state -ne 'NotEncrypted' -and $state -ne 'Unknown') { ($item.Flags -band 1) -eq 1 })
                MethodId      = $item.Method
                Method        = $method
                Protectors    = $protectors
                Errors        = $item.Errors
            }
        })
    $result.Evidence = $(if ($partly -or $failed) { 'Partial' } else { 'Read' })
    if ($partly) { $result.Reason = 'Part of how a drive is encrypted could not be read.' }
    $result
}

function Get-ITBitLockerApplied {
    <#
    .SYNOPSIS
        Whether Windows put the BitLocker policy from Intune to work: the scheduled task that copies it to the registry key
        Windows works with, and whether that key holds a setting.
    .DESCRIPTION
        Microsoft describes the order: the device receives the policy, the task 'BitLocker MDM policy Refresh' copies it to
        HKLM\SOFTWARE\Policies\Microsoft\FVE, and encryption starts. Both are in bitlocker.json from 30 December 2026.

        - Key: Set, Empty (no value, or no key) or NotRead. Group Policy writes there too, so Set does not show that the
          task ran.
        - Task: Succeeded, NeverRan, Failed, Running, NotFound (Windows did not list it, which a session without elevation can
          cause) or NotRead.
        - NotApplied, only when Intune asks for encryption (RequireDeviceEncryption 1), a Windows or data drive was not
          encrypted, the BitLocker log was read and has no failure to turn BitLocker on or to save a key:
            Both: the task never ran or failed, and the key is empty; One: one of the two.
          An empty key counts only when Intune also sets a setting with elements (an ADMX value): Microsoft does not say that
          RequireDeviceEncryption alone is copied there.
    .OUTPUTS
        An object with Evidence (Read, Partial or NoEvidence), Reason, Asked (whether Intune asks for encryption), Settings
        (how many BitLocker settings come from Intune), Key, Task, Drives (the drives not encrypted) and NotApplied.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $State, [AllowNull()] $Settings, [AllowEmptyCollection()][object[]] $Drives = @(), [Parameter(Mandatory)] $Log, [Parameter(Mandatory)] $Catalog)
    $words = $Catalog.applied
    $result = [pscustomobject]@{ Evidence = 'NoEvidence'; Reason = [string]$words.missing; Asked = $null; Settings = $null; Key = $null; Task = $null; Drives = [string[]]@(); NotApplied = $null }
    $fromIntune = @(if ($null -ne $Settings) { foreach ($record in @(Get-ITPropertyList $Settings 'Settings')) { if ($null -ne $record -and $record.Area -eq 'BitLocker' -and $null -ne $record.Value -and $record.FromIntune) { $record } } })
    if ($null -ne $Settings) {
        $result.Settings = $fromIntune.Count
        $result.Asked = @($fromIntune | Where-Object { $_.Setting -eq $words.require -and [string]$_.Value -eq '1' }).Count -gt 0
    }
    $file = $State.File
    if ($null -eq $file -or ($null -eq $file.Policy -and $null -eq $file.Tasks)) { return $result }

    $key = [pscustomobject]@{ State = 'NotRead'; Count = $null; Path = [string]$words.key; Detail = 'The record has nothing about this key.' }
    if ($null -ne $file.Policy) {
        if ($null -ne $file.Policy.Error) { $key.Detail = $file.Policy.Error }
        else { $key.Detail = $null; $key.Count = $file.Policy.Names.Count; $key.State = $(if ($key.Count) { 'Set' } else { 'Empty' }) }
    }
    $task = [pscustomobject]@{ State = 'NotRead'; Status = $null; LastRunUtc = $null; Code = $null; Text = $null; Label = [string]$words.taskLabel; Name = [string]$words.task; Detail = 'The record has nothing about the scheduled tasks.' }
    if ($null -ne $file.Tasks) {
        $found = @($file.Tasks.Items | Where-Object { $_.Name -eq $words.task }) | Select-Object -First 1
        if ($null -ne $file.Tasks.Error) { $task.Detail = $file.Tasks.Error }
        elseif ($null -eq $found) { $task.State = 'NotFound'; $task.Detail = 'Windows did not list this task. A session without elevation may not see it.' }
        else {
            $task.Status = $found.State
            $task.Detail = $found.Error
            if ($null -ne $found.LastResult) {
                $task.Code = '0x{0:x}' -f ($found.LastResult -band 0xFFFFFFFFL)
                $known = @($words.results | Where-Object { [long]$_.code -eq $found.LastResult }) | Select-Object -First 1
                if ($null -ne $known) { $task.State = [string]$known.state; $task.Text = [string]$known.text } else { $task.State = 'Failed' }
                # For a task that never ran, Windows gives a time in 1999, which the collection leaves out.
                if ($task.State -ne 'NeverRan') { $task.LastRunUtc = $found.LastRunUtc }
            }
        }
    }
    $result.Key = $key
    $result.Task = $task
    $lacking = @(if ($key.State -eq 'NotRead') { 'the policy key' }; if ($task.State -eq 'NotRead') { 'the scheduled task' })
    $result.Evidence = $(if ($lacking.Count) { 'Partial' } else { 'Read' })
    $result.Reason = $(if ($lacking.Count) { "Not read on the device: $($lacking -join ' and ')." })

    $result.Drives = [string[]]@(foreach ($drive in $Drives) { if ($null -ne $drive.State -and $drive.State.State -eq 'NotEncrypted' -and @('System', 'Fixed') -contains $drive.State.Type) { $drive.Drive } })
    $failed = @(foreach ($drive in $Drives) { $drive.Failures }).Count
    if ($result.Asked -and $result.Drives.Count -and $Log.Read -and -not $failed) {
        $noTask = $task.State -eq 'NeverRan' -or $task.State -eq 'Failed'
        $noKey = $key.State -eq 'Empty' -and @($fromIntune | Where-Object { $_.ValueFormat -eq 'Admx' }).Count -gt 0
        if ($noTask -and $noKey) { $result.NotApplied = 'Both' } elseif ($noTask -or $noKey) { $result.NotApplied = 'One' }
    }
    $result
}

function ConvertTo-ITBitLockerAppliedFinding {
    <#
    .SYNOPSIS
        The fact finding that a BitLocker policy from Intune was not put to work, or nothing. InstanceKey is
        'policy|notApplied'.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Applied, [AllowNull()] $ReadUtc, [Parameter(Mandatory)] $Catalog)
    if (-not $Applied.NotApplied) { return }
    $rule = $Catalog.findings.notApplied
    $task = $Applied.Task
    $where = $(if ($Applied.Drives.Count -eq 1) { "drive $($Applied.Drives[0]) was" } else { "drives $($Applied.Drives -join ', ') were" })
    $ran = $(switch ($task.State) {
            'NeverRan' { 'has never run' }
            'Failed' { "ended with $($task.Code)$(if ($task.Text) { " ($($task.Text.ToLowerInvariant()))" }) the last time it ran" }
            'Succeeded' { 'says that it worked' }
            'Running' { 'was running at that time' }
            default { 'could not be read' }
        })
    $holds = $(switch ($Applied.Key.State) { 'Empty' { 'holds no BitLocker setting' } 'Set' { 'holds BitLocker settings, which can also come from Group Policy' } default { 'could not be read' } })
    [pscustomobject]@{
        PSTypeName      = 'IntuneTroubleshooter.FactFinding'
        Id              = "BitLocker.$($rule.id)"
        Category        = 'BitLocker'
        Title           = $(if ($Applied.NotApplied -eq 'Both') { 'Intune''s BitLocker policy reached this device, but Windows did not put it to work' } else { 'Intune''s BitLocker policy reached this device, but Windows may not have put it to work' })
        Severity        = [string]$rule.severity
        Confidence      = [string]$(if ($Applied.NotApplied -eq 'Both') { $rule.confidence } else { $rule.weakConfidence })
        Summary         = "Intune asks for encryption, and $where not encrypted when the device was read. The BitLocker log has no error about it. The scheduled task '$($task.Name)', which puts the policy to work, $ran. The registry key it fills $holds."
        Cause           = [string]$rule.cause
        Mark            = 'Documented'
        Recommendations = [string[]]@($rule.actions)
        References      = @(foreach ($name in $rule.references) { $reference = Get-ITPropertyValue $Catalog.references $name; if ($null -ne $reference) { [pscustomobject]@{ title = [string]$reference.title; url = [string]$reference.url } } })
        Evidence        = @([pscustomobject]@{
                PSTypeName = 'IntuneTroubleshooter.Evidence'; SourceFile = "$($script:ITLocalRecordFolder)/bitlocker.json"; Record = $null; Timestamp = $(if ($ReadUtc -is [datetime]) { $ReadUtc }); TimeBasis = $(if ($ReadUtc -is [datetime]) { 'Utc' }); EventId = $null; CorrelationId = $null
                Excerpt = "Not encrypted: $($Applied.Drives -join ', '). Task '$($task.Name)': last result $(if ($task.Code) { $task.Code } else { 'not recorded' })$(if ($task.Text) { " ($($task.Text))" }). $($Applied.Key.Path): $(if ($null -ne $Applied.Key.Count) { "$($Applied.Key.Count) value(s)" } else { 'not read' })."
            })
        Setting         = $null
        InstanceKey     = 'policy|notApplied'
        Subject         = 'BitLocker policy from Intune'
        Problem         = New-ITFindingProblem ([string]$rule.title) ([string]$rule.many)
        ErrorCode       = $null
    }
}

function Get-ITBitLockerPolicy {
    <#
    .SYNOPSIS
        The BitLocker policy settings on the device that say something about a drive, one entry for each row of the
        comparison, and the names of the others.
    .DESCRIPTION
        From the settings of the policy store (Get-ITAppliedSetting, area BitLocker); which element of which setting says
        what is data (policies in Data/Facts/BitLocker.json). A setting that is disabled, or without the element, says nothing
        about a drive and is among the others.
    .OUTPUTS
        An object with Rows (Id, Setting, Label, Drives, AppliesTo, Policy (text), Values, Source, Rule) and Others (names).
        Source is empty for a setting from Intune.
    #>
    [CmdletBinding()]
    param([AllowNull()] $Settings, [Parameter(Mandatory)] $Catalog)
    $found = [ordered]@{}
    $records = $(if ($null -ne $Settings -and $Settings.PSObject.Properties['Settings']) { $Settings.Settings } else { $null })
    foreach ($record in $records) {
        if ($null -eq $record -or $record.Area -ne 'BitLocker' -or $null -eq $record.Value -or $found.Contains([string]$record.Setting)) { continue }
        $found[[string]$record.Setting] = $record
    }
    $used = @{}
    $rows = foreach ($rule in $Catalog.policies) {
        if (-not $found.Contains([string]$rule.setting)) { continue }
        $record = $found[[string]$rule.setting]
        $values = [ordered]@{}
        $texts = foreach ($element in $rule.elements) {
            $id = [string](Get-ITPropertyValue $element 'id')
            $value = $null
            if ($id) { foreach ($data in $record.ValueItems) { if ($record.ValueFormat -eq 'Admx' -and $data.Id -eq $id) { $value = [string]$data.Value } } }
            elseif ($record.ValueFormat -eq 'Plain') { $value = [string]$record.Value }
            if (-not $value -or "$($record.ValueDisplay)" -match '^Disabled') { continue }
            $values[[string]$element.is] = $value
            $text = [string](Get-ITPropertyValue $rule.values $value)
            if (-not $text) { $text = "Unrecognised ($(Format-ITFoundValue $value 40))" }
            $label = [string](Get-ITPropertyValue $element 'label')
            if ($label) { "$($label): $($text.Substring(0, 1).ToLowerInvariant() + $text.Substring(1))" } else { $text }
        }
        if (-not $values.Count) { continue }
        $used[[string]$rule.setting] = $true
        [pscustomobject]@{
            Id = [string]$rule.id; Setting = [string]$rule.setting; Label = [string]$rule.label; Drives = [string[]]@($rule.drives)
            AppliesTo = [string]$rule.appliesTo; Policy = (@($texts) -join '; '); Values = $values
            Source = $(if (-not $record.FromIntune) { $(if ($record.WinningSource) { [string]$record.WinningSource } else { 'not known' }) }); Rule = $rule
        }
    }
    [pscustomobject]@{ Rows = [object[]]@($rows); Others = [string[]]@($found.Keys | Where-Object { -not $used.ContainsKey($_) } | Sort-Object) }
}

function Compare-ITBitLockerPolicy {
    <#
    .SYNOPSIS
        What each policy asks of a drive beside what the drive has: Matches, Differs or CannotTell.
    .DESCRIPTION
        A drive that is not encrypted has no method, type or protector to compare, so only the policy that asks for encryption is
        judged for it. A difference is not a fault in itself: Windows uses these settings when encryption starts, so a drive
        that was encrypted before the policy came keeps what it had.
    .OUTPUTS
        One object for each row: Setting, Label, Policy, Drive (what the drive has), Verdict, Source.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Volume, [Parameter(Mandatory)] $Drive, [AllowEmptyCollection()][object[]] $Rows = @())
    $encrypted = $Volume.State -eq 'On' -or $Volume.State -eq 'ProtectionOff'
    $has = { param([int] $Type) foreach ($entry in $Volume.Protectors) { if ($null -ne $entry -and $entry.Type -eq $Type) { return $true } }; $false }
    foreach ($row in $Rows) {
        if (-not $Volume.Type -or $row.Drives -notcontains $Volume.Type) { continue }
        $verdict = 'CannotTell'
        $actual = $null
        $wanted = [string]@($row.Values.Values)[0]
        $known = $null -ne (Get-ITPropertyValue $row.Rule.values $wanted)
        $check = [string]$row.Rule.check
        if ($check -eq 'encrypted') {
            $actual = $Volume.Text
            if ($wanted -eq '1') { if ($Volume.State -eq 'On') { $verdict = 'Matches' } elseif ($Volume.State -eq 'NotEncrypted' -or $Volume.State -eq 'ProtectionOff' -or $Volume.State -eq 'Decrypting') { $verdict = 'Differs' } }
            elseif ($wanted -eq '0') { $verdict = 'Matches' }
        }
        elseif ($check -eq 'keySaved') {
            if ($Drive.KeyState -eq 'Saved') { $actual = 'Saved, by the event log'; $verdict = 'Matches' }
            elseif ($Drive.KeyState -eq 'Failed') { $actual = 'Not saved, by the event log'; if ($wanted -eq 'true') { $verdict = 'Differs' } }
            else { $actual = 'No event about it' }
            if ($wanted -eq 'false') { $verdict = 'Matches' }
        }
        elseif (-not $encrypted) { $actual = $(if ($Volume.State -ne 'Unknown') { $Volume.Text }) }
        elseif ($check -eq 'method') {
            $actual = $Volume.Method
            # Hardware encryption (5): Microsoft says the policy is ignored for a drive that encrypts itself.
            if ($known -and $null -ne $actual -and $Volume.MethodId -ne 5) { $verdict = $(if ("$($Volume.MethodId)" -eq $wanted) { 'Matches' } else { 'Differs' }) }
        }
        elseif ($check -eq 'type') {
            if ($null -ne $Volume.UsedSpaceOnly) {
                $actual = $(if ($Volume.UsedSpaceOnly) { 'Used space only' } else { 'Full encryption' })
                if ($wanted -eq '0') { $verdict = 'Matches' } elseif ($known) { $verdict = $(if (($wanted -eq '2') -eq $Volume.UsedSpaceOnly) { 'Matches' } else { 'Differs' }) }
            }
        }
        elseif ($check -eq 'protectors' -and $null -ne $Volume.Protectors) {
            $verdict = 'Matches'
            $there = New-Object 'System.Collections.Generic.List[string]'
            foreach ($entry in $Volume.Protectors) { if (@($row.Rule.elements | ForEach-Object { [int]$_.is }) -contains $entry.Type) { $there.Add($entry.Label) } }
            $actual = $(if ($there.Count) { $there -join '; ' } else { [string]$row.Rule.none })
            foreach ($type in $row.Values.Keys) {
                $value = [string]$row.Values[$type]
                $present = & $has ([int]$type)
                if (($value -eq '1' -and -not $present) -or ($value -eq '0' -and $present)) { $verdict = 'Differs' }
                elseif ($verdict -eq 'Matches' -and $null -eq (Get-ITPropertyValue $row.Rule.values $value)) { $verdict = 'CannotTell' }
            }
        }
        [pscustomobject]@{ Setting = $row.Setting; Label = $row.Label; Policy = $row.Policy; Drive = $actual; Verdict = $verdict; Source = $row.Source }
    }
}

function Add-ITBitLockerState {
    <#
    .SYNOPSIS
        Puts what was read from the drives beside what the event log says: the state of each drive, the policy comparison, the
        step "Turn on BitLocker" and whether a failure to turn it on is over.
    .DESCRIPTION
        The log has no event that says a drive is encrypted, so without this the step has no evidence on a healthy device.
        A drive that was protected when it was read, after its last failure, was turned on after all: the failure is then an
        earlier one. An event that names no drive is over when every drive of the device was protected.
    #>
    [CmdletBinding()]
    param([AllowEmptyCollection()][object[]] $Drives = @(), [Parameter(Mandatory)] $State, [Parameter(Mandatory)] $Policy, [Parameter(Mandatory)] $Catalog)
    $inside = @($State.Drives | Where-Object { $_.Type -ne 'Removable' })
    $all = $inside.Count -gt 0 -and @($inside | Where-Object { $_.State -ne 'On' }).Count -eq 0
    foreach ($drive in $Drives) {
        $volume = $State.Drives | Where-Object { $drive.Drive -and $_.Drive -eq $drive.Drive } | Select-Object -First 1
        $after = $null -eq $drive.SetupUtc -or $null -eq $State.ReadUtc -or $drive.SetupUtc -le $State.ReadUtc
        $on = $(if ($null -ne $volume) { $volume.State -eq 'On' } else { -not $drive.Drive -and $all })
        $drive.State = $volume
        if ($null -ne $volume) {
            $drive.Compare = [object[]]@(Compare-ITBitLockerPolicy -Volume $volume -Drive $drive -Rows $Policy.Rows)
            $step = $drive.Steps | Where-Object { $_.Id -eq 'turnOn' } | Select-Object -First 1
            $words = Get-ITPropertyValue $Catalog.state.states $volume.State
            if ($null -ne $step -and $null -ne $words.step -and ($step.State -eq 'noEvidence' -or ($on -and $after))) {
                $step.State = $(if ($on -and $drive.SetupFailures) { 'completedAfterRetry' } else { [string]$words.step })
                $step.Note = [string]$words.note
                $step.FirstUtc = $null; $step.LastUtc = $null; $step.Code = $null
            }
        }
        foreach ($failure in $drive.Failures) {
            if ($failure.Id -eq 'key') { continue }
            $last = $(if ($failure.Times.Count) { $failure.Times[$failure.Times.Count - 1] })
            if ($null -ne $last -and $null -ne $State.ReadUtc -and $last -gt $State.ReadUtc) { continue }
            if ($on) { $failure.Protected = $true } elseif ($null -ne $volume -and $volume.State -eq 'NotEncrypted') { $failure.Protected = $false }
        }
        if ($on -and $after -and ($drive.SetupState -eq 'Failed' -or $drive.SetupState -eq 'Reverted')) {
            $drive.SetupState = 'FailedBefore'
            if ($drive.KeyState -ne 'Failed') { $drive.Code = $null; $drive.Name = $null; $drive.Meaning = $null }
        }
    }
}
