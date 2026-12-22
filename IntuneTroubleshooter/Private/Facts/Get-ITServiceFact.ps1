function Get-ITServiceFact {
    <#
    .SYNOPSIS
        The state and start mode of the Windows services Intune depends on, from the services WMI listed
        (Win32_Service in device.json, in a package collected on the device) or the Services section of the package's
        msinfo32 report, with a finding for each one that is disabled or not running when it should be.
    .DESCRIPTION
        Reads Data/Facts/Services.json for the services and what each should be.

        A package collected on the device since 19 December 2026 has Win32_Service in
        IntuneTroubleshooter-LocalCollection/device.json (Read-ITDeviceInfoInput). When that class was read, it is the
        source: the list is complete (WMI lists every service), and a service whose state or start mode differs in the
        msinfo32 report, when the package has one too, has that noted in Detail. When device.json is missing or its
        Win32_Service could not be read, the msinfo32 report is read as for a package from Intune, and a report that is
        not usable then gives the reason for both.

        The report is found and read through the session (Read-ITPackageItemText), and parsed by
        ConvertFrom-ITMsInfoReport; ConvertTo-ITServiceFact makes the facts. A report that is missing, empty, unreadable,
        in a layout or language not recognised, or cut short before a service's row gives that service the assessment
        NoEvidence, never OK.
    .OUTPUTS
        IntuneTroubleshooter.ServiceFacts (see ConvertTo-ITServiceFact), and Problems.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] $Session,
        # What Read-ITMsInfoInput returned, when the caller has already read the report.
        $MsInfo,
        # What Read-ITDeviceInfoInput returned, when the caller has already read device.json.
        $DeviceInfo
    )
    $problems = New-Object 'System.Collections.Generic.List[object]'
    $catalog = $null
    try { $catalog = Get-ITFactCatalog -Name Services }
    catch {
        Add-ITFactProblem -List $problems -Area 'Services' -Source 'Data/Facts/Services.json' -Message (Get-ITErrorText $_)
        return [pscustomobject]@{ PSTypeName = 'IntuneTroubleshooter.ServiceFacts'; Source = $null; WrittenAt = $null; Evidence = 'NoEvidence'; Reason = 'The service list shipped with the module could not be read.'; Complete = $false; Services = @(); Findings = @(); Problems = $problems.ToArray() }
    }
    if ($null -eq $MsInfo) {
        $MsInfo = Read-ITMsInfoInput -Session $Session
        foreach ($problem in $MsInfo.Problems) { $problems.Add($problem) }
    }
    if ($null -eq $DeviceInfo) {
        $DeviceInfo = Read-ITDeviceInfoInput -Session $Session
        foreach ($problem in $DeviceInfo.Problems) { $problems.Add($problem) }
    }
    $table = $null
    $unavailable = $null
    if ($DeviceInfo.Present) {
        $class = Get-ITDeviceInfoClass -DeviceInfo $DeviceInfo -Class 'Win32_Service'
        if ($null -eq $class.Part) { $unavailable = "The services were not read from WMI: $($class.Problem)" }
        else {
            # The services WMI listed, in the shape of msinfo32's Services table, so one assessment serves both.
            $captured = $DeviceInfo.Info.CapturedUtc
            $table = [pscustomobject]@{
                SourceFile       = "$($DeviceInfo.Path) (WMI Win32_Service)"
                WrittenAt        = $(if ($null -ne $captured) { ([datetime]$captured).ToString('yyyy-MM-ddTHH:mm:ssZ', [cultureinfo]::InvariantCulture) })
                Recognised       = $true
                ServicesFound    = $true
                ServicesComplete = $true
                Services         = [object[]]@(foreach ($row in $class.Part.Instances) {
                        [pscustomobject]@{
                            Name        = $row.Name
                            DisplayName = $row.DisplayName
                            State       = $row.State
                            StartMode   = $row.StartMode
                            Line        = $null
                            Record      = $row.Index
                            Text        = "Name '$($row.Name)', DisplayName '$($row.DisplayName)', State '$($row.State)', StartMode '$($row.StartMode)'"
                        }
                    })
            }
        }
    }
    $facts = $(if ($null -ne $table) { ConvertTo-ITServiceFact -MsInfo $table -Catalog $catalog -Origin Wmi -Other $MsInfo.Report }
        else { ConvertTo-ITServiceFact -MsInfo $MsInfo.Report -Catalog $catalog -Reason $MsInfo.Reason -Unavailable $unavailable })
    $facts | Add-Member -NotePropertyName Problems -NotePropertyValue $problems.ToArray()
    $facts
}

function Read-ITMsInfoInput {
    <#
    .SYNOPSIS
        Finds, reads and parses the package's msinfo32 report once, for the device and service facts.
    .OUTPUTS
        An object with Report (ConvertFrom-ITMsInfoReport, or nothing), Path, Reason (why there is no usable report)
        and Problems (what could not be read, and what was not recognised, with the file).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Session)
    $problems = New-Object 'System.Collections.Generic.List[object]'
    $report = $null
    $reason = $null
    $path = $null
    try {
        $device = Get-ITFactCatalog -Name Device
        $read = Read-ITPackageItemText -Session $Session -Definition $device.artifacts.msinfo
        $path = $read.Path
        if ($read.Error) {
            $reason = "The msinfo32 report $(if ($read.Path) { "$($read.Path) " })could not be read: $($read.Error)"
            Add-ITFactProblem -List $problems -Area 'MsInfo' -Source $(if ($read.Path) { $read.Path } else { 'msinfo32.log' }) -Message $read.Error
        }
        elseif (-not $read.Found) {
            $reason = $(if ($read.Status -eq 'NotCollected') { "The msinfo32 report was asked for but not collected$(if ($read.HResult -and [string]$read.HResult -ne '0x00000000') { " ($($read.HResult))" })." } else { 'The package has no msinfo32 report.' })
        }
        elseif (-not $read.Text) { $reason = "The msinfo32 report $($read.Path) is empty." }
        else {
            $report = ConvertFrom-ITMsInfoReport -Text $read.Text -SourceFile $read.Path -Catalog $device
            foreach ($warning in $report.Warnings) { Add-ITFactProblem -List $problems -Area 'MsInfo' -Source $read.Path -Message $warning -Kind Unrecognised }
        }
    }
    catch {
        $report = $null
        $reason = "The msinfo32 report $(if ($path) { "$path " })could not be read: $(Get-ITErrorText $_)"
        Add-ITFactProblem -List $problems -Area 'MsInfo' -Source $(if ($path) { $path } else { 'msinfo32.log' }) -Message (Get-ITErrorText $_)
    }
    [pscustomobject]@{ Report = $report; Path = $path; Reason = $reason; Problems = $problems.ToArray() }
}

function Read-ITIpconfigInput {
    <#
    .SYNOPSIS
        Finds, reads and parses the package's ipconfig /all output once, for the device and network facts.
    .OUTPUTS
        An object with Ipconfig (ConvertFrom-ITIpconfig, or nothing), Path, Reason and Problems.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Session)
    $problems = New-Object 'System.Collections.Generic.List[object]'
    $parsed = $null
    $reason = $null
    $path = $null
    try {
        $device = Get-ITFactCatalog -Name Device
        $read = Read-ITPackageItemText -Session $Session -Definition $device.artifacts.ipconfig
        $path = $read.Path
        if ($read.Error) {
            $reason = "The ipconfig /all output $(if ($read.Path) { "$($read.Path) " })could not be read: $($read.Error)"
            Add-ITFactProblem -List $problems -Area 'Ipconfig' -Source $(if ($read.Path) { $read.Path } else { 'ipconfig /all' }) -Message $read.Error
        }
        elseif (-not $read.Found) {
            $reason = $(if ($read.Status -eq 'NotCollected') { "ipconfig /all was asked for but not collected$(if ($read.HResult -and [string]$read.HResult -ne '0x00000000') { " ($($read.HResult))" })." } else { 'The package has no ipconfig /all output.' })
        }
        elseif (-not $read.Text) { $reason = "The ipconfig /all output $($read.Path) is empty." }
        else {
            $parsed = ConvertFrom-ITIpconfig -Text $read.Text -SourceFile $read.Path -Catalog $device
            foreach ($warning in $parsed.Warnings) { Add-ITFactProblem -List $problems -Area 'Ipconfig' -Source $read.Path -Message $warning -Kind Unrecognised }
            if (-not $parsed.Recognised) { $reason = "The ipconfig /all output $($read.Path) is not in a layout this module recognises (it may be in another language)." }
        }
    }
    catch {
        $parsed = $null
        $reason = "The ipconfig /all output $(if ($path) { "$path " })could not be read: $(Get-ITErrorText $_)"
        Add-ITFactProblem -List $problems -Area 'Ipconfig' -Source $(if ($path) { $path } else { 'ipconfig /all' }) -Message (Get-ITErrorText $_)
    }
    [pscustomobject]@{ Ipconfig = $parsed; Path = $path; Reason = $reason; Problems = $problems.ToArray() }
}

function ConvertTo-ITServiceFact {
    <#
    .SYNOPSIS
        Assesses each service of Services.json against a parsed msinfo32 report.
    .DESCRIPTION
        Assessment, per service:
        - OK: the row is there, its state and start mode are known values, and it is as expected.
        - Disabled: start mode Disabled. A finding with the service's disabledSeverity.
        - NotRunning: expected Running (expect Running) and its state is another known value. A finding with
          stoppedSeverity.
        - Unrecognised: its state or start mode is not a value Win32_Service documents. Never OK, never a guess: a
          finding with Severity Low and Confidence Insufficient evidence, quoting the value.
        - NotListed: the services table is complete but has no row for it. For a service that is optional (installed
          only when needed, such as the Intune Management Extension) this is information, not a finding; otherwise a
          finding with Confidence Possible, because the report alone cannot say why it is missing.
        - NoEvidence: no report, or a report not recognised or cut short before the row. Never OK.
        Findings carry the report's line as evidence.

        With -Origin Wmi, MsInfo is the services WMI listed (Win32_Service, from device.json, in the same shape: see
        Get-ITServiceFact), the wording says when WMI was queried, Line is empty and the evidence's Record is the
        instance's place in the list. -Other is then the msinfo32 report, when the package has one too: a service it
        gives another state or start mode has that noted in Detail (msinfo32 ran earlier in the collection, so a
        service can have changed in between).
    .PARAMETER Unavailable
        Why the services could not be read from WMI, for a package that has device.json: put before the reason when the
        msinfo32 report is not usable either.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseLiteralInitializerForHashtable', '', Justification = 'States and start modes are compared ordinally, as Win32_Service documents them.')]
    [CmdletBinding()]
    param(
        [AllowNull()] $MsInfo,
        [Parameter(Mandatory)] $Catalog,
        [AllowNull()][string] $Reason,
        [ValidateSet('MsInfo', 'Wmi')][string] $Origin = 'MsInfo',
        [AllowNull()] $Other,
        [AllowNull()][string] $Unavailable
    )
    $wmiOrigin = $Origin -eq 'Wmi'
    $when = $(if ($wmiOrigin) { 'when WMI was queried' } else { 'when msinfo32 ran' })
    # Ordinal: a value written in another case is not the documented value, so it is reported, not matched.
    $states = New-Object System.Collections.Hashtable ([System.StringComparer]::Ordinal)
    foreach ($state in $Catalog.states) { $states[[string]$state] = $true }
    $modes = New-Object System.Collections.Hashtable ([System.StringComparer]::Ordinal)
    foreach ($mode in $Catalog.startModes) { $modes[[string]$mode] = $true }
    $rows = New-Object System.Collections.Hashtable ([System.StringComparer]::OrdinalIgnoreCase)
    $usable = $null -ne $MsInfo -and $MsInfo.ServicesFound
    if ($usable) { foreach ($row in $MsInfo.Services) { if ($row.Name -and -not $rows.ContainsKey($row.Name)) { $rows[$row.Name] = $row } } }
    if ($null -ne $MsInfo -and -not $Reason) {
        if (-not $MsInfo.Recognised) { $Reason = "The msinfo32 report $($MsInfo.SourceFile) is not in a layout this module recognises (it may be in another language)." }
        elseif (-not $MsInfo.ServicesFound) { $Reason = "The msinfo32 report $($MsInfo.SourceFile) has no Services table this module can read." }
    }
    if ($Unavailable -and -not $usable) { $Reason = "$Unavailable $(if ($Reason) { $Reason } else { 'No msinfo32 report was read.' })" }
    $source = $(if ($null -ne $MsInfo) { $MsInfo.SourceFile })
    $complete = $usable -and $MsInfo.ServicesComplete
    # The other report's rows (msinfo32, when the services were read from WMI), to note a service it shows otherwise.
    $otherRows = New-Object System.Collections.Hashtable ([System.StringComparer]::OrdinalIgnoreCase)
    if ($wmiOrigin -and $null -ne $Other -and $Other.ServicesFound) {
        foreach ($row in $Other.Services) { if ($row.Name -and -not $otherRows.ContainsKey($row.Name)) { $otherRows[$row.Name] = $row } }
    }
    $findings = New-Object 'System.Collections.Generic.List[object]'
    $items = foreach ($service in $Catalog.services) {
        $row = $(if ($usable) { $rows[[string]$service.name] })
        $assessment = $null
        $detail = $null
        if ($null -ne $row) {
            $stateKnown = [bool]$states[[string]$row.State]
            $modeKnown = [bool]$modes[[string]$row.StartMode]
            if (-not $stateKnown -or -not $modeKnown) {
                $assessment = 'Unrecognised'
                $detail = "State '$(Format-ITFoundValue $row.State)' and start mode '$(Format-ITFoundValue $row.StartMode)' are not both values Win32_Service documents."
            }
            elseif ($row.StartMode -eq 'Disabled') {
                $assessment = 'Disabled'
                $detail = "Start mode Disabled (state $($row.State)) $when."
            }
            elseif ($service.expect -eq 'Running' -and $row.State -ne 'Running') {
                $assessment = 'NotRunning'
                $detail = "State $($row.State) (start mode $($row.StartMode)) $when; it is expected to be running."
            }
            else {
                $assessment = 'OK'
                $detail = "State $($row.State), start mode $($row.StartMode)."
            }
            $otherRow = $otherRows[[string]$service.name]
            if ($null -ne $otherRow -and ($otherRow.State -cne $row.State -or $otherRow.StartMode -cne $row.StartMode)) {
                $detail = "$detail The msinfo32 report ($($Other.SourceFile), line $($otherRow.Line)), written earlier in the collection, gives state '$(Format-ITFoundValue $otherRow.State)', start mode '$(Format-ITFoundValue $otherRow.StartMode)'."
            }
        }
        elseif ($complete -and $wmiOrigin) {
            $assessment = 'NotListed'
            $detail = $(if ($service.optional -and (Get-ITPropertyValue $service 'notInstalled')) { "Not among the services WMI listed ($source). $($service.notInstalled)" } else { "Not among the services WMI listed ($source), which is every service of the device." })
        }
        elseif ($complete) {
            $assessment = 'NotListed'
            $detail = $(if ($service.optional -and (Get-ITPropertyValue $service 'notInstalled')) { "Not listed in the Services table of $source. $($service.notInstalled)" } else { "Not listed in the complete Services table of $source." })
        }
        else {
            $assessment = 'NoEvidence'
            $detail = $(if ($Reason) { $Reason } elseif ($usable) { "Not listed in $source, whose Services table may be incomplete (the report may have been cut short)." } else { 'No msinfo32 report was read.' })
        }

        $severity = $null
        $confidence = $null
        switch ($assessment) {
            'Disabled' { $severity = $service.disabledSeverity; $confidence = 'Confirmed' }
            'NotRunning' { if ($service.stoppedSeverity) { $severity = $service.stoppedSeverity; $confidence = 'Confirmed' } }
            'Unrecognised' { $severity = 'Low'; $confidence = 'Insufficient evidence' }
            'NotListed' { if (-not $service.optional) { $severity = 'Medium'; $confidence = 'Possible' } }
        }
        $evidence = @()
        if ($null -ne $row) {
            $evidence = @([pscustomobject]@{
                    PSTypeName    = 'IntuneTroubleshooter.Evidence'
                    SourceFile    = $source
                    Record        = $(if ($wmiOrigin) { $row.Record } else { $row.Line })
                    Timestamp     = $null
                    TimeBasis     = $null
                    EventId       = $null
                    CorrelationId = $null
                    Excerpt       = Format-ITFoundValue $row.Text 300
                })
        }
        if ($severity) {
            $texts = Get-ITPropertyValue (Get-ITPropertyValue $Catalog 'findings') $assessment
            $words = @{ Disabled = 'disabled'; NotRunning = 'not running'; Unrecognised = 'state not recognised'; NotListed = 'not listed' }
            $finding = [pscustomobject]@{
                PSTypeName = 'IntuneTroubleshooter.FactFinding'
                Id         = "Service.$assessment.$($service.name)"
                Category   = 'Services'
                Title      = "$($service.displayName) ($($service.name)): $($words[$assessment])"
                Severity   = $severity
                Confidence = $confidence
                Summary    = "$detail $($service.impact)"
                Cause      = $service.role
                Mark       = $service.mark
                Recommendations = [string[]]@(if (Get-ITPropertyValue $texts 'recommendation') { [string](Get-ITPropertyValue $texts 'recommendation') })
                Evidence   = $evidence
                References = @($service.references)
                Problem    = New-ITFindingProblem ([string](Get-ITPropertyValue $texts 'problem')) ([string](Get-ITPropertyValue $texts 'problems'))
                ErrorCode  = $null
            }
            $findings.Add($finding)
        }
        [pscustomobject]@{
            PSTypeName  = 'IntuneTroubleshooter.ServiceFact'
            Name        = [string]$service.name
            DisplayName = [string]$service.displayName
            Expect      = [string]$service.expect
            Found       = $null -ne $row
            State       = $(if ($null -ne $row) { $row.State })
            StartMode   = $(if ($null -ne $row) { $row.StartMode })
            Assessment  = $assessment
            Detail      = $detail
            Role        = [string]$service.role
            Source      = $source
            Line        = $(if ($null -ne $row) { $row.Line })
            Evidence    = $evidence
            References  = @($service.references)
        }
    }
    [pscustomobject]@{
        PSTypeName = 'IntuneTroubleshooter.ServiceFacts'
        Source     = $source
        WrittenAt  = $(if ($null -ne $MsInfo) { $MsInfo.WrittenAt })
        Evidence   = $(if ($usable) { 'Read' } else { 'NoEvidence' })
        Reason     = $(if (-not $usable) { $(if ($Reason) { $Reason } else { 'No msinfo32 report was read.' }) } elseif (-not $complete) { "The Services table of $source may be incomplete: it is the last section of the report." })
        Complete   = $complete
        Services   = [object[]]@($items)
        Findings   = $findings.ToArray()
    }
}
