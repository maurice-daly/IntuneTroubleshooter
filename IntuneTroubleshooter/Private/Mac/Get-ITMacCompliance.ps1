function Read-ITMacPortalDevice {
    <#
    .SYNOPSIS
        Reads from Company Portal's own log what Intune told it about this Mac: the compliance state, and when Intune last had
        a successful check-in.
    .DESCRIPTION
        Company Portal asks Intune for the devices of its user and writes each answer into its log, in a form made for its
        developers:
            <time> | httpConnector | ... | Successfully parsed response of type JSONReply<DeviceDTO> for request ... Result: DeviceDTO(..., serialNumber: Optional("..."), ...
        An answer can hold every device of the user, also phones and PCs. Only the part with the serial number of this Mac is used. One
        without a serial number (Company Portal wrote none before December 2026) cannot be told from another device, so it is
        counted in NotNamed and nothing is taken from it. No serial number and no other device leaves this function.
        The times are UTC, as seen. Microsoft does not document the log.
    .OUTPUTS
        An object with Readings (AtUtc, Original, Line, State, GraceUntilUtc, LastCheckInUtc, IssuesRecorded and Issues), Others and NotNamed (the
        parts left out), and Unread (answers about devices whose line is not in the form this module reads).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyString()][string] $Text, [Parameter(Mandatory)][string] $SerialNumber)
    $culture = [System.Globalization.CultureInfo]::InvariantCulture
    $toUtc = [System.Globalization.DateTimeStyles]::AssumeUniversal -bor [System.Globalization.DateTimeStyles]::AdjustToUniversal
    $time = { param([string] $Value, [string] $Format) $at = [datetime]::MinValue; if ([datetime]::TryParseExact($Value, $Format, $culture, $toUtc, [ref] $at)) { $at } }
    $readings = [System.Collections.Generic.List[object]]::new()
    $others = 0
    $notNamed = 0
    $unread = 0
    $heads = [regex]::Matches($Text, '(?m)^(?<t>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})[.:]?\d* \|[^\r\n]*?Successfully parsed response of type JSONReply<(?:Array<)?DeviceDTO>')
    foreach ($head in $heads) {
        # A record goes on until the next line that starts with a time.
        $next = [regex]::new('(?m)^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}[.:]?\d* \|').Match($Text, $head.Index + $head.Length)
        $record = $(if ($next.Success) { $Text.Substring($head.Index, $next.Index - $head.Index) } else { $Text.Substring($head.Index) })
        $starts = [regex]::Matches($record, '(?<![A-Za-z<])DeviceDTO\(')
        for ($i = 0; $i -lt $starts.Count; $i++) {
            $from = $starts[$i].Index
            $part = $record.Substring($from, $(if ($i + 1 -lt $starts.Count) { $starts[$i + 1].Index } else { $record.Length }) - $from)
            $serial = [regex]::Match($part, '\bserialNumber: Optional\("(?<v>[^"]*)"\)')
            if (-not $serial.Success -or -not $serial.Groups['v'].Value) { $notNamed++; continue }
            if ($serial.Groups['v'].Value -cne $SerialNumber) { $others++; continue }
            $at = & $time $head.Groups['t'].Value 'yyyy-MM-dd HH:mm:ss'
            if ($null -eq $at) { $unread++; continue }
            $value = {
                param([string] $Name)
                $found = [regex]::Match($part, "\b_?${Name}: [^(]*?\(wrappedValue: (?<v>[^(),]+(?:\([^()]*\))?)\)")
                if ($found.Success) { $found.Groups['v'].Value.Trim() }
            }
            $date = { param([string] $Value) if ($Value -match '^Optional\((\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) \+0000\)$') { & $time $Matches[1] 'yyyy-MM-dd HH:mm:ss' } }
            $state = & $value 'complianceState'
            $grace = & $date (& $value 'inGracePeriodUntilDateTime')
            $issues = [System.Collections.Generic.List[string]]::new()
            foreach ($issue in [regex]::Matches($part, 'ComplianceIssueDTO\(settingID: (?:Optional\("(?<id>[^"]*)"\)|nil), title: (?:Optional\("(?<title>[^"]*)"\)|nil)')) {
                $name = $(if ($issue.Groups['title'].Value) { $issue.Groups['title'].Value } else { $issue.Groups['id'].Value })
                $issues.Add($(if ($name) { Format-ITFoundValue $name 120 } else { '(no title)' }))
            }
            $readings.Add([pscustomobject]@{
                    AtUtc          = $at
                    Original       = $head.Groups['t'].Value
                    Line           = 1 + ($Text.Substring(0, $head.Index) -split "`n").Count - 1
                    State          = $(if ($state) { Format-ITFoundValue ($state -replace '^.*\bComplianceStateDTO\.', '') 80 })
                    # The year 9999 stands for no grace period.
                    GraceUntilUtc  = $(if ($null -ne $grace -and $grace.Year -lt 9000) { $grace })
                    LastCheckInUtc = (& $date (& $value 'lastSuccessfulCheckinEndTime'))
                    IssuesRecorded = [bool]($part -match '\bcomplianceIssues: Optional\(\[')
                    Issues         = $issues.ToArray()
                })
        }
    }
    # An answer whose line does not start with a time this module reads is in none of the records above.
    $unread += [regex]::Matches($Text, 'Successfully parsed response of type JSONReply<(?:Array<)?DeviceDTO>').Count - $heads.Count
    [pscustomobject]@{ Readings = $readings.ToArray(); Others = $others; NotNamed = $notNamed; Unread = $unread }
}

function Register-ITMacComplianceSource {
    <#
    .SYNOPSIS
        Puts what Company Portal showed about this Mac into the session as the source 'CompanyPortal:Company Portal', so the flow engine reads
        it as it reads the agent log.
    .DESCRIPTION
        A record of the source is a short sentence made of the values in Company Portal's own names, in the form the pattern mcomp.portal
        reads, because the line itself holds the serial number, the user's other devices and addresses. SourceFile and Record say
        where the line is. Without the Mac's serial number (commands/hardware.json) no answer can be told to be about this
        Mac, so none is used. Done once for a session.
    .OUTPUTS
        An object with Readings (in time order), NotNamed, Files, LastWrittenUtc and Reason when there is no reading.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Changes the in-memory session only.')]
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Session)
    $done = $null
    if ($Session.Cache.TryGetValue('MacCompliance', [ref] $done)) { return $done }
    $name = 'CompanyPortal:Company Portal'
    $folder = 'logs/company-portal/'
    $done = [pscustomobject]@{ Readings = [object[]]@(); NotNamed = 0; Files = 0; Reason = $null }
    $source = Add-ITSessionSource -Session $Session -Record (New-ITSourceRecord -Name $name -Kind 'Log' -Parser 'MacCompanyPortal' -Category 'Compliance')
    $Session.Cache[$source.Key] = [object[]]@()
    $serial = $null
    $hardware = Read-ITMacJson -Session $Session -Path 'commands/hardware.json' -Request 'system_profiler: hardware and software'
    if ($null -ne $hardware.Data) { foreach ($entry in (Get-ITJsonArray (Get-ITPropertyValue $hardware.Data 'SPHardwareDataType'))) { if (-not $serial) { $serial = [string](Get-ITPropertyValue $entry 'serial_number') } } }
    $paths = [string[]]@(foreach ($path in $Session.MacFiles.Keys) { if ($path.StartsWith($folder, [System.StringComparison]::Ordinal) -and $path.EndsWith('.log', [System.StringComparison]::OrdinalIgnoreCase)) { $path } })
    [Array]::Sort($paths, [System.StringComparer]::Ordinal)
    if ($paths.Count -eq 0) {
        $done.Reason = "The package has no log of Company Portal."
        foreach ($item in @($Session.MacCollection.Items)) { if ($item.Request -ceq 'Company Portal log' -and $item.Outcome -and $item.Outcome -cne 'Collected') { $done.Reason = "The collector has no log of Company Portal ($($item.Outcome)): $($item.Reason)" } }
    }
    elseif (-not $serial) { $done.Reason = 'The serial number of the Mac is not in the package, so what Company Portal wrote cannot be told to be about this Mac.' }
    else {
        $all = [System.Collections.Generic.List[object]]::new()
        foreach ($path in $paths) {
            $display = "$($Session.MacPrefix)$path"
            $source.Files.Add($display)
            try { $parsed = Read-ITMacPortalDevice -Text ([string](Read-ITPackageText -Listing $Session.Listing -File $Session.MacFiles[$path] -MaxBytes 16MB)) -SerialNumber $serial }
            catch { $source.Errors.Add("${display}: $(Format-ITFoundValue $_.Exception.GetBaseException().Message 300)"); continue }
            $done.Files++
            $done.NotNamed += $parsed.NotNamed
            if ($parsed.Unread) { Add-ITSourceWarning -Source $source -Text "${display}: $($parsed.Unread) answer(s) of Intune about devices have a time or a line this module does not read, and were left out." }
            foreach ($reading in $parsed.Readings) { $all.Add(($reading | Add-Member -NotePropertyName File -NotePropertyValue $display -PassThru)) }
        }
        $done.Readings = [object[]]@($all | Sort-Object -Property AtUtc, File, Line)
        if ($done.Files -eq 0) { $done.Reason = "None of the $($paths.Count) file(s) of Company Portal's log could be read." }
        elseif ($done.Readings.Count -eq 0) { $done.Reason = "Company Portal's log has no answer of Intune that names this Mac$(if ($done.NotNamed) { " ($($done.NotNamed) name no device)" })." }
        if ($done.Files) { $source.Present = $true; $source.Parsed = $true }
    }
    if ($done.Reason) { Add-ITSourceWarning -Source $source -Text $done.Reason }
    $zone = $(if ($null -ne $Session.TimeZone) { $Session.TimeZone.Info })
    $culture = [System.Globalization.CultureInfo]::InvariantCulture
    $records = [object[]]@(foreach ($reading in $done.Readings) {
            [pscustomobject]@{
                PSTypeName = 'IntuneTroubleshooter.Event'; EventId = "$name#$($reading.File)#$($reading.Line)"; TimestampUtc = $reading.AtUtc
                LocalTimestamp = $(if ($null -ne $zone) { [datetime]::SpecifyKind([System.TimeZoneInfo]::ConvertTimeFromUtc($reading.AtUtc, $zone), [System.DateTimeKind]::Unspecified) })
                OriginalTimestamp = $reading.Original; TimeBasis = 'Utc'; Source = $name; Category = 'Compliance'; Operation = $null; CorrelationId = $null; ApplicationId = $null; ScriptId = $null; UserContext = $null
                Severity = 'Information'; SourceFile = $reading.File; Record = $reading.Line; Data = @{}
                Message = "Company Portal, about this Mac: complianceState: $(if ($reading.State) { $reading.State } else { '(not recorded)' }); lastSuccessfulCheckinEndTime: $(if ($null -ne $reading.LastCheckInUtc) { $reading.LastCheckInUtc.ToString('yyyy-MM-dd HH:mm:ss', $culture) } else { '(not recorded)' }); complianceIssues: $(if ($reading.IssuesRecorded) { [string]$reading.Issues.Count } else { '(not recorded)' })$(if ($reading.Issues.Count) { " ($(@($reading.Issues | Select-Object -First 5) -join '; '))" })"
            }
        })
    if ($source.Present) { $source.Records = $records.Count; Set-ITSourcePeriod -Source $source -Events $records }
    $Session.Cache[$source.Key] = $records
    $Session.Cache['MacCompliance'] = $done
    $done
}

function Get-ITMacComplianceInstance {
    <#
    .SYNOPSIS
        What the package holds about compliance: one instance with one attempt, made of the latest answer of the Mac to each of the commands
        Intune reads a Mac's state with (DeviceInformation, SecurityInfo) and of what Company Portal showed.
    .DESCRIPTION
        The log of MDM commands holds that a command was answered, not what the answer said. Extra holds Asked (the
        latest answer to each command), Portal (Register-ITMacComplianceSource) and Latest (its latest reading).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Context, [Parameter(Mandatory)] $Session)
    $flow = $Context.Knowledge.FlowById['macCompliance']
    if ($null -eq $flow) { return }
    $portal = Register-ITMacComplianceSource -Session $Session
    $latest = [ordered]@{}
    $shown = [System.Collections.Generic.List[object]]::new()
    foreach ($match in (Get-ITFlowItem -Context $Context -PatternId (Get-ITMacPatternId -Context $Context -Prefix 'mcomp.'))) {
        if ($match.PatternId -eq 'mcomp.portal') { $shown.Add($match); continue }
        # The user's channel is asked for the same, and answers about the user only.
        if ($match.Record.Data['Channel'] -cne 'device') { continue }
        $latest[[string]$match.Captures['command']] = $match
    }
    if ($latest.Count -eq 0 -and $shown.Count -eq 0) { return }
    $instance = New-ITFlowInstance -Flow $flow -Key 'macCompliance' -Label 'This Mac'
    $attempt = New-ITFlowAttempt -Instance $instance -OpenedBy $null
    foreach ($command in $latest.Keys) { $attempt.Items.Add([pscustomobject]@{ M = $latest[$command]; Link = 'sharedId' }) }
    foreach ($match in $shown) { $attempt.Items.Add([pscustomobject]@{ M = $match; Link = 'sharedId' }) }
    $instance.Extra['Asked'] = @(foreach ($command in $latest.Keys) { [pscustomobject]@{ Command = $command; Answer = [string]$latest[$command].Captures['answer']; AtUtc = $latest[$command].TimeUtc } })
    $instance.Extra['Portal'] = $portal
    $instance.Extra['Latest'] = $(if ($portal.Readings.Count) { $portal.Readings[$portal.Readings.Count - 1] })
    $instance
}

function Get-ITMacComplianceFinding {
    <#
    .SYNOPSIS
        MCMP-001: the latest time Company Portal showed this Mac, it showed it as not compliant.
    .DESCRIPTION
        It is what Company Portal said then, never this module's verdict: Intune works out the state and the package does
        not hold it, so whether it is still so cannot be told. A state this module does not know makes no finding; it is quoted in the
        report and listed as unrecognised.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Instance, [Parameter(Mandatory)] $Context)
    $latest = $Instance.Extra['Latest']
    if ($null -eq $latest -or $latest.State -cne 'notCompliant') { return }
    $first = $latest
    $count = 0
    $readings = @($Instance.Extra['Portal'].Readings)
    for ($i = $readings.Count - 1; $i -ge 0 -and $readings[$i].State -ceq 'notCompliant'; $i--) { $first = $readings[$i]; $count++ }
    $presence = [pscustomobject]@{ State = 'cannotTell'; Why = "Company Portal showed it at $(Format-ITMacFindingTime $latest.AtUtc). Intune works out the compliance state, and the package does not hold what it is now." }
    $evidence = @(foreach ($item in $Instance.Attempts[0].Items) { if ($item.M.PatternId -eq 'mcomp.portal' -and $item.M.TimeUtc -eq $latest.AtUtc) { New-ITAnalysisEvidence -Match $item.M -Link $item.Link -Note 'What Company Portal wrote into its log, shortened to the values used.' } })
    $values = @{
        atText = (Format-ITMacFindingTime $latest.AtUtc)
        issues = $(if ($latest.Issues.Count) { " The settings it named: $(@($latest.Issues | Select-Object -First 5 | ForEach-Object { "'$_'" }) -join ', ')$(if ($latest.Issues.Count -gt 5) { ", and $($latest.Issues.Count - 5) more" })." } else { ' It named no setting.' })
        grace  = $(if ($null -ne $latest.GraceUntilUtc) { " The grace period it gave ends at $(Format-ITMacFindingTime $latest.GraceUntilUtc)." })
        asked  = $(if ($null -ne $latest.LastCheckInUtc) { " The last successful check-in Intune knew of then was at $(Format-ITMacFindingTime $latest.LastCheckInUtc)." })
    }
    $Instance.Presence = $presence.State
    $Instance.PresenceWhy = $presence.Why
    New-ITFinding -RuleId 'MCMP-001' -Context $Context -Values $values -Instance $Instance -Step (Find-ITItemById -List $Instance.Deciding.Steps -Value 'portal') -Confidence 'High confidence' -Presence $presence -Evidence $evidence -Occurrences $count -FirstSeenUtc $first.AtUtc -LastSeenUtc $latest.AtUtc -Code '' -Placed 'flow only'
}

function Get-ITMacComplianceDetail {
    <#
    .SYNOPSIS
        What the report says about compliance beyond the steps: when the Mac last answered each command, and what Company Portal showed, with its time.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Instance)
    $portal = $Instance.Extra['Portal']
    $latest = $Instance.Extra['Latest']
    [pscustomobject]@{
        Asked  = @($Instance.Extra['Asked'])
        Portal = [pscustomobject]@{
            State          = $(if ($null -ne $latest) { $latest.State })
            AtUtc          = $(if ($null -ne $latest) { $latest.AtUtc })
            GraceUntilUtc  = $(if ($null -ne $latest) { $latest.GraceUntilUtc })
            LastCheckInUtc = $(if ($null -ne $latest) { $latest.LastCheckInUtc })
            IssuesRecorded = [bool]($null -ne $latest -and $latest.IssuesRecorded)
            Issues         = [string[]]@(if ($null -ne $latest) { $latest.Issues })
            Readings       = $portal.Readings.Count
            NotNamed       = $portal.NotNamed
            Reason         = $portal.Reason
        }
    }
}

function Add-ITMacManagementDetail {
    <#
    .SYNOPSIS
        Adds Detail to the view of a check-in or compliance instance (Get-ITMacMdmDetail, Get-ITMacComplianceDetail). Other views are left as they are.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $View, [Parameter(Mandatory)] $Instance)
    switch ($Instance.Flow.Id) {
        'macMdmCheckIn' { $View | Add-Member -NotePropertyName Detail -NotePropertyValue (Get-ITMacMdmDetail -Instance $Instance) }
        'macCompliance' { $View | Add-Member -NotePropertyName Detail -NotePropertyValue (Get-ITMacComplianceDetail -Instance $Instance) }
    }
}
