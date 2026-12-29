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
        An object with Evidence (Read, Partial or NoEvidence), Reason, ReadUtc, WithoutLetter and Drives
        (IntuneTroubleshooter.BitLockerVolumeState: Drive, Type, State, Text, Say, Percentage, UsedSpaceOnly, MethodId,
        Method, Protectors (Type, Label, Count), Errors).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Session, [Parameter(Mandatory)] $Catalog, [Parameter(Mandatory)] $Problems)
    $result = [pscustomobject]@{ Evidence = 'NoEvidence'; Reason = $null; ReadUtc = $null; WithoutLetter = $null; Drives = [object[]]@() }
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
