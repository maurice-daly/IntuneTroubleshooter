# The areas only some flows need, for a run limited to some modes: an area is made when one of its flows is followed.
# The areas not named here (device, collection, services, network) are part of every report.
$script:ITFactAreaFlow = @{
    Settings             = 'cspPolicy', 'compliance'
    Autopilot            = 'enrollment', 'autopilotEsp', 'autopilotDevicePreparation'
    StateHistory         = 'win32App', 'platformScript', 'autopilotEsp', 'autopilotDevicePreparation'
    DeliveryOptimization = 'win32App', 'lobApp', 'windowsUpdate'
    Entra                = 'enrollment', 'mdmSync', 'imeCheckIn', 'autopilotEsp', 'autopilotDevicePreparation'
    BitLocker            = 'cspPolicy', 'compliance'
    Identity             = 'enrollment', 'mdmSync', 'imeCheckIn', 'autopilotEsp', 'autopilotDevicePreparation'
    LocalAdministrators  = 'enrollment', 'mdmSync', 'imeCheckIn', 'autopilotEsp', 'autopilotDevicePreparation'
    LocalIdentity        = 'enrollment', 'mdmSync', 'imeCheckIn', 'autopilotEsp', 'autopilotDevicePreparation'
    Updates              = @('windowsUpdate')
}

function Get-ITFactSet {
    <#
    .SYNOPSIS
        All the facts the readers make from one session, as one plain object the result object can embed.
    .DESCRIPTION
        Reads the msinfo32 report, ipconfig /all and, in a package collected on the device, the device details read
        from WMI (device.json, Read-ITDeviceInfoInput) once, then makes, each in its own try/catch so one area that
        fails does not stop the others:
        - Device and Collection: the report headline (Get-ITDeviceFact).
        - Settings: the applied settings view (Get-ITAppliedSetting).
        - Services: the services Intune depends on (Get-ITServiceFact).
        - Network: adapters and endpoint test runs per service (Get-ITNetworkFact).
        - Autopilot: the Autopilot registration (Get-ITAutopilotFact): the profile the device downloaded and its tenant
          against the tenant the device is joined to, the TPM state, and the hardware hash.
        - StateHistory: how app, script and setup states changed while the collector ran (Get-ITStateHistoryFact), from
          its registry snapshots. Its findings are made later, when the flows are known (Get-ITStateHistoryFinding).
        - DeliveryOptimization: its configuration, traffic by source, cache and errors (Get-ITDeliveryOptimizationFact), as
          Windows' own cmdlets reported them on the device. The analysis adds the app downloads the IME logs.
        - Entra: sign-in, token and device registration errors with Microsoft Entra ID (Get-ITEntraFact), from their two event
          logs.
        - BitLocker: for each drive, whether its recovery key was saved to Microsoft Entra ID, and why BitLocker could not be
          turned on, from the BitLocker Management event log; how the drive is encrypted now, when the package was collected on
          the device; and the policy settings beside it (Get-ITBitLockerFact).
        - Identity: whether the device is joined and enrolled in Intune, and whether the tenant's MDM addresses are Intune's
          (Get-ITIdentityFact), from dsregcmd /status and the Enrollments registry key.
        - LocalAdministrators: who is in the local Administrators group and why (Get-ITLocalAdministratorFact), as read on
          the device. Its findings are made later, when the flows are known (Get-ITLocalAdministratorFinding).
        - LocalIdentity: the certificate the device uses for Intune, the Windows Hello for Business policy, and the state
          of a domain join and hybrid join (Get-ITLocalIdentityFact), from the three identity records read on the device.
        - Updates: the updates Windows offered at collection, its last scan and its build (Get-ITUpdateFact).
        Problems gathers every problem of every area: what could not be read and what was not recognised, each with
        its source and message. Findings gathers the finding candidates of the areas (settings that failed or were not
        applied, services disabled or not running, an Autopilot profile from another tenant than the joined one, a TPM
        not ready for Autopilot attestation, a sign-in or join Microsoft Entra ID did not accept, a BitLocker recovery key
        that was not saved, a drive BitLocker could not be turned on for, a joined device that is not enrolled, an MDM
        address that is not Intune's, an Intune device certificate that has expired), each with severity, confidence and evidence. Notes gathers quiet
        notes that are not problems (such as values Win32_Service does not document on services the analysis does not
        check), for the Limits of the report's Coverage page. Timings gives the milliseconds each area took.

        With -Flow, an area that none of those flows needs ($script:ITFactAreaFlow) is not made: it is null, its name is in
        LeftOut, and LeftOutText names what was left out in words.
    .PARAMETER Flow
        The flows the run follows (the chosen modes' flows). Without it every area is made.
    .OUTPUTS
        IntuneTroubleshooter.FactSet.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', 'Session', Justification = 'Used inside the area script blocks, which the rule does not follow.')]
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Session, [string[]] $Flow)
    $problems = New-Object 'System.Collections.Generic.List[object]'
    $timings = [ordered]@{}
    $clock = [System.Diagnostics.Stopwatch]::StartNew()
    # What each area reads, for the status line.
    $labels = @{
        MsInfo       = 'the msinfo32 report'
        Ipconfig     = 'ipconfig /all'
        DeviceInfo   = 'the device details from WMI'
        Device       = 'device and collection'
        Settings     = 'settings applied from Intune'
        Services     = 'services Intune depends on'
        Network      = 'network adapters and endpoint tests'
        Autopilot    = 'Autopilot registration (profile, tenant, TPM, hardware hash)'
        StateHistory = 'app, script and setup states over time (collector registry snapshots)'
        DeliveryOptimization = 'Delivery Optimization (configuration, traffic, errors)'
        Entra        = 'Microsoft Entra ID sign-in and registration errors'
        BitLocker    = 'BitLocker drive encryption and recovery keys'
        Identity     = 'join, enrollment in Intune and MDM addresses'
        LocalAdministrators = 'members of the local Administrators group'
        LocalIdentity = 'certificates, Windows Hello for Business policy and hybrid join, read on the device'
        Updates      = 'updates Windows offers, and where they come from'
    }
    $leftOut = New-Object 'System.Collections.Generic.List[string]'
    foreach ($name in 'Settings', 'Autopilot', 'StateHistory', 'DeliveryOptimization', 'Entra', 'BitLocker', 'Identity', 'LocalAdministrators', 'LocalIdentity', 'Updates') {
        if ($PSBoundParameters.ContainsKey('Flow') -and @($script:ITFactAreaFlow[$name] | Where-Object { $Flow -contains $_ }).Count -eq 0) { $leftOut.Add($name) }
    }
    $area = {
        param([string] $Name, [scriptblock] $Block)
        if ($leftOut.Contains($Name)) { return , $null }
        $started = $clock.ElapsedMilliseconds
        Write-ITStatus "  Facts: $($labels[$Name])."
        $value = $null
        try { $value = & $Block }
        catch { Add-ITFactProblem -List $problems -Area $Name -Source $Name -Message "The $Name facts could not be made: $(Get-ITErrorText $_)" }
        $timings[$Name] = $clock.ElapsedMilliseconds - $started
        if ($null -ne $value -and $value.PSObject.Properties['Problems']) { foreach ($problem in $value.Problems) { $problems.Add($problem) } }
        , $value
    }
    $msinfo = & $area 'MsInfo' { Read-ITMsInfoInput -Session $Session }
    $ipconfig = & $area 'Ipconfig' { Read-ITIpconfigInput -Session $Session }
    if ($null -eq $msinfo) { $msinfo = [pscustomobject]@{ Report = $null; Path = $null; Reason = 'The msinfo32 report could not be read.'; Problems = @() } }
    if ($null -eq $ipconfig) { $ipconfig = [pscustomobject]@{ Ipconfig = $null; Path = $null; Reason = 'ipconfig /all could not be read.'; Problems = @() } }
    $deviceInfo = & $area 'DeviceInfo' { Read-ITDeviceInfoInput -Session $Session }
    # Its failure is a problem of the area; the facts are then made from msinfo32, as for a package from Intune.
    if ($null -eq $deviceInfo) { $deviceInfo = [pscustomobject]@{ Info = $null; Present = $false; Path = $null; Reason = 'The device details from WMI could not be read.'; Problems = @(); Notes = @() } }
    $notes = New-Object 'System.Collections.Generic.List[string]'
    if ($deviceInfo.PSObject.Properties['Notes']) { foreach ($note in $deviceInfo.Notes) { if ($note) { $notes.Add([string]$note) } } }
    $device = & $area 'Device' { Get-ITDeviceFact -Session $Session -MsInfo $msinfo -Ipconfig $ipconfig -DeviceInfo $deviceInfo }
    $settings = & $area 'Settings' { Get-ITAppliedSetting -Session $Session }
    $services = & $area 'Services' { Get-ITServiceFact -Session $Session -MsInfo $msinfo -DeviceInfo $deviceInfo }
    $network = & $area 'Network' { Get-ITNetworkFact -Session $Session -Ipconfig $ipconfig }
    $autopilot = & $area 'Autopilot' { Get-ITAutopilotFact -Session $Session }
    $history = & $area 'StateHistory' { Get-ITStateHistoryFact -Session $Session }
    # Its policies, and those of the update facts, are among the settings, which a run without the policy flows leaves
    # out: they are then read for these two alone, and stay out of the facts.
    $deliverySettings = $settings
    if ($leftOut.Contains('Settings') -and -not ($leftOut.Contains('DeliveryOptimization') -and $leftOut.Contains('Updates'))) {
        try { $deliverySettings = Get-ITAppliedSetting -Session $Session }
        catch { Add-ITFactProblem -List $problems -Area 'DeliveryOptimization' -Source 'Settings' -Message "The policies for Delivery Optimization and Windows Update could not be read: $(Get-ITErrorText $_)" }
    }
    $delivery = & $area 'DeliveryOptimization' { Get-ITDeliveryOptimizationFact -Session $Session -Settings $deliverySettings }
    $entra = & $area 'Entra' { Get-ITEntraFact -Session $Session -Autopilot $(if ($null -ne $autopilot) { $autopilot.Autopilot }) }
    $bitlocker = & $area 'BitLocker' { Get-ITBitLockerFact -Session $Session -Device $(if ($null -ne $device) { $device.Device }) -Settings $settings }
    $identity = & $area 'Identity' { Get-ITIdentityFact -Session $Session -Autopilot $(if ($null -ne $autopilot) { $autopilot.Autopilot }) -Entra $entra -Device $(if ($null -ne $device) { $device.Device }) }
    $administrators = & $area 'LocalAdministrators' { Get-ITLocalAdministratorFact -Session $Session -Identity $identity }
    $localIdentity = & $area 'LocalIdentity' { Get-ITLocalIdentityFact -Session $Session -Autopilot $(if ($null -ne $autopilot) { $autopilot.Autopilot }) }
    $updates = & $area 'Updates' { Get-ITUpdateFact -Session $Session -Settings $deliverySettings }
    if ($null -ne $autopilot -and $autopilot.PSObject.Properties['Notes']) { foreach ($note in $autopilot.Notes) { if ($note) { $notes.Add([string]$note) } } }

    $findings = New-Object 'System.Collections.Generic.List[object]'
    foreach ($part in @($settings, $services, $network, $autopilot, $entra, $bitlocker, $identity, $localIdentity, $updates)) {
        if ($null -ne $part -and $part.PSObject.Properties['Findings']) { foreach ($finding in $part.Findings) { $findings.Add($finding) } }
    }
    # Expected when a data file cannot be read: the facts made from it have reported that already, with the reason
    # (a problem of their area above), so here only its version is left unknown.
    $versions = $(try { (Get-ITFactCatalog -Name Settings).version } catch { $null })
    [pscustomobject]@{
        PSTypeName    = 'IntuneTroubleshooter.FactSet'
        SchemaVersion = 1
        DataVersions  = [pscustomobject]@{
            Device        = $(try { (Get-ITFactCatalog -Name Device).version } catch { $null })
            Settings      = $versions
            SettingsAreas = $(try { (Get-ITFactCatalog -Name SettingsAreas).version } catch { $null })
            Services      = $(try { (Get-ITFactCatalog -Name Services).version } catch { $null })
            Network       = $(try { (Get-ITFactCatalog -Name Network).version } catch { $null })
            Autopilot     = $(try { (Get-ITFactCatalog -Name Autopilot).version } catch { $null })
            StateHistory  = $(try { (Get-ITFactCatalog -Name StateHistory).version } catch { $null })
            DeliveryOptimization = $(try { (Get-ITFactCatalog -Name DeliveryOptimization).version } catch { $null })
            Entra         = $(try { (Get-ITFactCatalog -Name Entra).version } catch { $null })
            BitLocker     = $(try { (Get-ITFactCatalog -Name BitLocker).version } catch { $null })
            Identity      = $(try { (Get-ITFactCatalog -Name Identity).version } catch { $null })
            LocalAdministrators = $(try { (Get-ITFactCatalog -Name LocalAdministrators).version } catch { $null })
            LocalIdentity = $(try { (Get-ITFactCatalog -Name LocalIdentity).version } catch { $null })
            Updates       = $(try { (Get-ITFactCatalog -Name Updates).version } catch { $null })
        }
        Device        = $(if ($null -ne $device) { $device.Device })
        Collection    = $(if ($null -ne $device) { $device.Collection })
        Settings      = $settings
        Services      = $services
        Network       = $network
        Autopilot     = $(if ($null -ne $autopilot) { $autopilot.Autopilot })
        StateHistory  = $history
        DeliveryOptimization = $delivery
        Entra         = $entra
        BitLocker     = $bitlocker
        Identity      = $identity
        LocalAdministrators = $administrators
        LocalIdentity = $localIdentity
        Updates       = $updates
        Findings      = $findings.ToArray()
        Problems      = $problems.ToArray()
        Notes         = [string[]]$notes.ToArray()
        LeftOut       = [string[]]$leftOut.ToArray()
        LeftOutText   = ((@(foreach ($name in $leftOut) { $labels[$name] })) -join '; ')
        Timings       = [pscustomobject]$timings
    }
}
