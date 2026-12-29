function Read-ITMacAdapter {
    <#
    .SYNOPSIS
        The network services of a Mac at collection, from system_profiler's SPNetworkDataType (commands/network.json), in
        the shape the Windows adapters have, so the Network page's table and the Connection fact read both alike.
    .DESCRIPTION
        One entry per network service, in the Mac's own service order. Kind is the service's type in plain words
        (AirPort is Apple's old name for Wi-Fi). An entry counts as connected when it has an IPv4 or IPv6 address:
        system_profiler lists every service, also one with no cable or network, and those have a configuration method
        and no address. Seen on a Mac with macOS 27.2 on 28 December 2026; a form this does not recognise is returned as
        Recognised false with the reason, never as an empty list of adapters.
    .OUTPUTS
        An object with Recognised, Reason, Adapters and Skipped (how many entries of the list are not objects).
    #>
    [CmdletBinding()]
    param([AllowNull()] $Data)
    $list = Get-ITJsonArray (Get-ITPropertyValue $Data 'SPNetworkDataType')
    if ($list -isnot [System.Array]) { return [pscustomobject]@{ Recognised = $false; Reason = 'It has no SPNetworkDataType list.'; Adapters = @(); Skipped = 0 } }
    $texts = {
        param($value)
        $value = Get-ITJsonArray $value
        foreach ($entry in $value) { if ($entry -is [string] -and $entry.Trim()) { $entry.Trim() } }
    }
    $kinds = @{ AirPort = 'Wi-Fi'; Ethernet = 'Ethernet'; 'IEEE80211' = 'Wi-Fi' }
    # Entries that are not objects are counted (Skipped), so the caller can say that the list is not complete.
    $skipped = 0
    $adapters = @(foreach ($service in $list) {
            if ($service -isnot [System.Management.Automation.PSCustomObject]) { $skipped++; continue }
            $ipv4 = Get-ITPropertyValue $service 'IPv4'
            $ipv6 = Get-ITPropertyValue $service 'IPv6'
            $type = [string](Get-ITPropertyValue $service 'type')
            # A service without a type has $type null (a cast of nothing gives null, not ''), which ContainsKey refuses.
            $kind = $(if ($type -and $kinds.ContainsKey($type)) { $kinds[$type] } elseif ($type -match '^VPN\b') { 'VPN' } else { Format-ITFoundValue $type 60 })
            $addresses = [string[]]@(& $texts (Get-ITPropertyValue $ipv4 'Addresses'))
            $addresses6 = [string[]]@(& $texts (Get-ITPropertyValue $ipv6 'Addresses'))
            $router = Get-ITPropertyValue $ipv4 'Router'
            $method = [string](Get-ITPropertyValue $ipv4 'ConfigMethod')
            $connected = ($addresses.Count + $addresses6.Count) -gt 0
            [pscustomobject]@{
                PSTypeName      = 'IntuneTroubleshooter.MacAdapter'
                Name            = Format-ITFoundValue (Get-ITPropertyValue $service '_name') 200
                Kind            = $kind
                Description     = Format-ITFoundValue (Get-ITPropertyValue $service 'interface') 60
                MediaState      = $(if (-not $connected) { 'No address' })
                Connected       = $connected
                PhysicalAddress = Format-ITFoundValue (Get-ITPropertyValue (Get-ITPropertyValue $service 'Ethernet') 'MAC Address') 40
                DhcpEnabled     = $(if ($method -ceq 'DHCP') { 'Yes' } elseif ($method) { "No ($(Format-ITFoundValue $method 40))" })
                IPv4            = $addresses
                IPv6            = $addresses6
                Gateways        = [string[]]@(if ($router -is [string] -and $router.Trim()) { $router.Trim() })
                DnsServers      = [string[]]@(& $texts (Get-ITPropertyValue (Get-ITPropertyValue $service 'DNS') 'ServerAddresses'))
                DnsSuffix       = $null
                Virtual         = $kind -ceq 'VPN'
                Line            = $null
                Header          = $null
                Unrecognised    = @()
            }
        })
    # A list in which nothing is a network service is a form this module does not read, never a Mac without services.
    if ($skipped -gt 0 -and $adapters.Count -eq 0) { return [pscustomobject]@{ Recognised = $false; Reason = "None of the $skipped entry(ies) of its SPNetworkDataType list is an object."; Adapters = @(); Skipped = $skipped } }
    [pscustomobject]@{ Recognised = $true; Reason = $null; Adapters = $adapters; Skipped = $skipped }
}

function Read-ITMacNetworkInput {
    <#
    .SYNOPSIS
        commands/network.json of a Mac package, read once for the device and the network facts: the adapters, the path,
        and why there are none.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Session)
    $problems = New-Object 'System.Collections.Generic.List[object]'
    $read = Read-ITMacJson -Session $Session -Path 'commands/network.json' -Request 'system_profiler: network'
    $result = [pscustomobject]@{ Path = $read.Path; Present = $read.Found; Recognised = $false; Reason = $read.Reason; Adapters = @(); Problems = @() }
    if ($read.Error) {
        $result.Reason = "$($read.Path) could not be read: $($read.Error)"
        Add-ITFactProblem -List $problems -Area 'Network' -Source $read.Path -Message $read.Error
    }
    elseif ($read.Found) {
        $parsed = Read-ITMacAdapter -Data $read.Data
        $result.Recognised = $parsed.Recognised
        $result.Adapters = @($parsed.Adapters)
        if (-not $parsed.Recognised) {
            $result.Reason = "$($read.Path) is not in a form this module recognises: $($parsed.Reason)"
            Add-ITFactProblem -List $problems -Area 'Network' -Source $read.Path -Message $parsed.Reason -Kind Unrecognised
        }
        elseif ($parsed.Skipped -gt 0) { Add-ITFactProblem -List $problems -Area 'Network' -Source $read.Path -Message "$($parsed.Skipped) entry(ies) of its SPNetworkDataType list are not objects and were left out, so the list of network services may not be complete." -Kind Unrecognised }
    }
    $result.Problems = $problems.ToArray()
    $result
}

function Get-ITMacDeviceFact {
    <#
    .SYNOPSIS
        The facts of the report headline for a Mac: the device, and how and when the package was collected.
    .DESCRIPTION
        The same facts a Windows result has, each from what the macOS collector wrote, with its source:
        - DeviceName: the local host name (system_profiler, commands/hardware.json).
        - Manufacturer: Apple. Model: the model as Apple names it, with the chip and the model identifier.
        - SerialNumber: system_profiler's.
        - OperatingSystem: macOS, its version and build (commands/sw_vers.txt, else the collector's record). A Windows
          result has this fact under the name Windows; a Mac result has no Windows fact.
        - TimeZone: the one the session found (the record's IANA name).
        - Connection: the network services with an address and a router at collection (commands/network.json).
        - LastSignedInUser: the user at the sign-in window, else the one signed in at collection
          (commands/sign-ins.txt).
        - Enrolled: when the profile that holds the management (MDM) payload was installed (commands/profiles.json).
        - Management: whether the Mac is enrolled, through Automated Device Enrollment or by the user, and whether the
          MDM server is Intune's (commands/profiles-status.txt). Only a Mac result has this fact.
        A file the collector did not write gives NotFound with the collector's own reason; one whose content is not in
        the form seen on a Mac gives Unrecognised with what was found, never a guess.
    .OUTPUTS
        IntuneTroubleshooter.DeviceFacts: Device, Collection, Problems.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Session, $Network)
    $problems = New-Object 'System.Collections.Generic.List[object]'
    $record = $Session.MacCollection
    $recordPath = "$($Session.MacPrefix)collection.json"
    if ($null -eq $Network) { $Network = Read-ITMacNetworkInput -Session $Session; foreach ($p in $Network.Problems) { $problems.Add($p) } }
    # A fact for a file that gave nothing: not there (with the collector's reason) or not readable.
    $missing = {
        param([string] $Name, $Read)
        if ($Read.Error) { Add-ITFactProblem -List $problems -Area 'Device' -Source $Read.Path -Message $Read.Error; return New-ITFact -Name $Name -Status Unreadable -Source $Read.Path -Detail $Read.Error }
        New-ITFact -Name $Name -Status NotFound -Source $(if ($Read.Found) { $Read.Path }) -Detail $Read.Reason
    }
    $text = { param($value) if ($value -is [string] -and $value.Trim()) { Format-ITFoundValue $value.Trim() 200 } }

    # system_profiler: hardware and software.
    $hardwareRead = Read-ITMacJson -Session $Session -Path 'commands/hardware.json' -Request 'system_profiler: hardware and software'
    $hardware = $null
    $software = $null
    if ($null -ne $hardwareRead.Data) {
        foreach ($entry in (Get-ITJsonArray (Get-ITPropertyValue $hardwareRead.Data 'SPHardwareDataType'))) { if ($entry -is [System.Management.Automation.PSCustomObject]) { $hardware = $entry; break } }
        foreach ($entry in (Get-ITJsonArray (Get-ITPropertyValue $hardwareRead.Data 'SPSoftwareDataType'))) { if ($entry -is [System.Management.Automation.PSCustomObject]) { $software = $entry; break } }
    }
    # The file is there and is JSON, and holds something other than system_profiler's object (nothing, a list, text):
    # its facts are Unrecognised, never NotFound without a reason.
    $hardwareOdd = $hardwareRead.Found -and -not $hardwareRead.Error -and $hardwareRead.Data -isnot [System.Management.Automation.PSCustomObject]
    $hardwareOddText = 'It does not hold an object with SPHardwareDataType and SPSoftwareDataType, the form this module reads.'
    if ($hardwareOdd) { Add-ITFactProblem -List $problems -Area 'Device' -Source $hardwareRead.Path -Message $hardwareOddText -Kind Unrecognised }
    $profilerFact = {
        param([string] $Name, $Part, [string] $PartName, [string] $Property)
        if ($hardwareOdd) { return New-ITFact -Name $Name -Status Unrecognised -Source $hardwareRead.Path -Detail $hardwareOddText }
        if ($null -eq $hardwareRead.Data) { return & $missing $Name $hardwareRead }
        $value = & $text (Get-ITPropertyValue $Part $Property)
        if ($value) { return New-ITFact -Name $Name -Value $value -Source "$($hardwareRead.Path) ($PartName, $Property)" }
        New-ITFact -Name $Name -Status NotFound -Source $hardwareRead.Path -Detail "$PartName in $($hardwareRead.Path) has no $Property."
    }
    $deviceName = & $profilerFact 'DeviceName' $software 'SPSoftwareDataType' 'local_host_name'
    $serial = & $profilerFact 'SerialNumber' $hardware 'SPHardwareDataType' 'serial_number'
    $manufacturer = New-ITFact -Name 'Manufacturer' -Value 'Apple' -Source $recordPath -Detail 'The package is from a Mac, and Apple makes every Mac.'
    $model = & $profilerFact 'Model' $hardware 'SPHardwareDataType' 'machine_name'
    if ($model.Status -eq 'Found') {
        # The chip and the model identifier tell two Macs of one name apart ('MacBook Air (Apple M5, Mac17,3)').
        $extra = @(foreach ($property in 'chip_type', 'machine_model') { $value = & $text (Get-ITPropertyValue $hardware $property); if ($value) { $value } })
        if ($extra.Count) { $model = New-ITFact -Name 'Model' -Value "$($model.Value) ($($extra -join ', '))" -Source "$($hardwareRead.Path) (SPHardwareDataType: machine_name, chip_type, machine_model)" }
    }

    # macOS: sw_vers, else what the collector's record holds.
    $versionRead = Read-ITMacText -Session $Session -Path 'commands/sw_vers.txt' -Request 'sw_vers'
    $os = $null
    if ($versionRead.Found -and $null -eq $versionRead.Error) {
        $fields = @{}
        foreach ($line in ($versionRead.Text -split '\r?\n')) { if ($line -match '^\s*(ProductName|ProductVersion|BuildVersion)\s*:\s*(\S.*?)\s*$') { $fields[$Matches[1]] = Format-ITFoundValue $Matches[2] 60 } }
        if ($fields['ProductVersion']) { $os = New-ITFact -Name 'OperatingSystem' -Value ([pscustomobject]@{ Name = $(if ($fields['ProductName']) { $fields['ProductName'] } else { 'macOS' }); Version = $fields['ProductVersion']; Build = $fields['BuildVersion'] }) -Source "$($versionRead.Path) (sw_vers)" }
        else { Add-ITFactProblem -List $problems -Area 'Device' -Source $versionRead.Path -Message 'sw_vers printed no ProductVersion line.' -Kind Unrecognised }
    }
    elseif ($versionRead.Error) { Add-ITFactProblem -List $problems -Area 'Device' -Source $versionRead.Path -Message $versionRead.Error }
    if ($null -eq $os) {
        if ($record.OsVersion) { $os = New-ITFact -Name 'OperatingSystem' -Value ([pscustomobject]@{ Name = 'macOS'; Version = $record.OsVersion; Build = $record.OsBuild }) -Source "$recordPath (macOS)" -Detail $(if ($versionRead.Reason) { "Not from sw_vers: $($versionRead.Reason)" }) }
        else { $os = New-ITFact -Name 'OperatingSystem' -Status NotFound -Detail "Neither $($versionRead.Path) nor $recordPath gives the macOS version." }
    }

    # Time zone.
    $timeZone = $null
    if ($null -ne $Session.TimeZone -and $Session.TimeZone.Id) { $timeZone = New-ITFact -Name 'TimeZone' -Value $Session.TimeZone.Id -Source $Session.TimeZone.Source }
    elseif ($record.TimeZoneId) { $timeZone = New-ITFact -Name 'TimeZone' -Value $record.TimeZoneId -Source $recordPath -Detail 'This computer does not know the time zone by this name, so times are shown in UTC only.' }
    else { $timeZone = New-ITFact -Name 'TimeZone' -Status NotFound -Source $recordPath -Detail 'The collector''s record names no time zone.' }

    # Connection: the services with an address and a router.
    $connection = $null
    if (-not $Network.Recognised) { $connection = New-ITFact -Name 'Connection' -Status $(if (-not $Network.Present) { 'NotFound' } elseif ($Network.Problems.Count -and $Network.Problems[0].Kind -eq 'Error') { 'Unreadable' } else { 'Unrecognised' }) -Source $Network.Path -Detail $Network.Reason }
    else {
        $routed = @(foreach ($adapter in $Network.Adapters) { if ($adapter.Connected -and @($adapter.Gateways).Count) { $adapter } })
        if ($routed.Count -eq 0) { $connection = New-ITFact -Name 'Connection' -Status NotDetermined -Source $Network.Path -Detail 'No network service had both an address and a router at collection.' }
        else {
            $parts = @(foreach ($adapter in $routed) { "$($adapter.Kind)$(if ($adapter.Name -and $adapter.Name -cne $adapter.Kind) { " ($($adapter.Name))" })" })
            $connection = New-ITFact -Name 'Connection' -Value ([pscustomobject]@{ Text = ($parts -join '; '); Adapters = [string[]]@($routed | ForEach-Object { $_.Name }); Virtual = [bool](@($routed | Where-Object { $_.Virtual }).Count) }) -Source $Network.Path -Detail $(if ($routed.Count -gt 1) { 'More than one network service had an address and a router. They are in the Mac''s own order of use.' })
        }
    }

    # Who signed in: the collector writes two lines of its own before the output of the last command.
    $signRead = Read-ITMacText -Session $Session -Path 'commands/sign-ins.txt' -Request 'Who is and was signed in'
    $lastUser = $null
    if ($signRead.Found -and $null -eq $signRead.Error) {
        $now = $null
        $window = $null
        foreach ($line in ($signRead.Text -split '\r?\n')) {
            if ($line -match '^signed in now:\s*(\S.*?)\s*$') { $now = $Matches[1] }
            elseif ($line -match '^last user at the sign-in window:\s*(\S.*?)\s*$') { $window = $Matches[1] }
        }
        if ($now -ceq 'nobody') { $now = $null }
        $valid = '^[A-Za-z0-9_][A-Za-z0-9_.@\-]{0,254}$'
        if ($window -and $window -match $valid) { $lastUser = New-ITFact -Name 'LastSignedInUser' -Value ([pscustomobject]@{ User = $window; DisplayName = $null }) -Source "$($signRead.Path) (last user at the sign-in window)" -Detail $(if ($now -and $now -cne $window) { "Signed in when the package was collected: $(Format-ITFoundValue $now)." } elseif ($now) { 'The same user was signed in when the package was collected.' } else { 'Nobody was signed in when the package was collected.' }) }
        elseif ($now -and $now -match $valid) { $lastUser = New-ITFact -Name 'LastSignedInUser' -Value ([pscustomobject]@{ User = $now; DisplayName = $null }) -Source "$($signRead.Path) (signed in now)" -Detail 'The user signed in when the package was collected. The sign-in window named no last user.' }
        else { $lastUser = New-ITFact -Name 'LastSignedInUser' -Status NotFound -Source $signRead.Path -Detail 'Nobody was signed in at collection, and the sign-in window named no last user.' }
    }
    else { $lastUser = & $missing 'LastSignedInUser' $signRead }

    $management = Get-ITMacManagementFact -Session $Session -Problems $problems
    $enrolled = Get-ITMacEnrolledFact -Session $Session -Problems $problems

    [pscustomobject]@{
        PSTypeName = 'IntuneTroubleshooter.DeviceFacts'
        Device     = [pscustomobject]@{
            DeviceName       = $deviceName
            Manufacturer     = $manufacturer
            Model            = $model
            SerialNumber     = $serial
            OperatingSystem  = $os
            TimeZone         = $timeZone
            Connection       = $connection
            LastSignedInUser = $lastUser
            Enrolled         = $enrolled
            Management       = $management
        }
        Collection = Get-ITMacCollectionFact -Session $Session
        Problems   = $problems.ToArray()
    }
}

function Get-ITMacManagementFact {
    <#
    .SYNOPSIS
        Whether the Mac is enrolled in device management, how, and with which server, from "profiles status -type
        enrollment" (commands/profiles-status.txt).
    .DESCRIPTION
        The command prints three lines, as seen on macOS 27.2 on 28 December 2026: "Enrolled via DEP: Yes|No", "MDM
        enrollment: Yes (User Approved)|Yes|No" and, when enrolled, "MDM server: <address>". DEP is Apple's old name for
        Automated Device Enrollment. The server is Intune's when its host is manage.microsoft.com or below it; only the
        scheme and host are kept. A line in another form is a problem and its part of the value stays empty: the fact
        is Unrecognised when the enrollment line itself is missing.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Session, [Parameter(Mandatory)][AllowEmptyCollection()] $Problems)
    $read = Read-ITMacText -Session $Session -Path 'commands/profiles-status.txt' -Request 'profiles status -type enrollment'
    if ($read.Error) { Add-ITFactProblem -List $Problems -Area 'Device' -Source $read.Path -Message $read.Error; return New-ITFact -Name 'Management' -Status Unreadable -Source $read.Path -Detail $read.Error }
    if (-not $read.Found) { return New-ITFact -Name 'Management' -Status NotFound -Detail $read.Reason }
    $automated = $null; $enrolled = $null; $approved = $null; $server = $null; $intune = $null; $serverOdd = $false
    foreach ($line in ($read.Text -split '\r?\n')) {
        if ($line -match '^\s*Enrolled via DEP:\s*(Yes|No)\b') { $automated = $Matches[1] -ceq 'Yes' }
        elseif ($line -match '^\s*MDM enrollment:\s*(Yes|No)\b(.*)$') { $enrolled = $Matches[1] -ceq 'Yes'; if ($enrolled) { $approved = $Matches[2] -match 'User Approved' } }
        elseif ($line -match '^\s*MDM server:\s*(?<scheme>[A-Za-z][A-Za-z0-9+.\-]*)://(?:[^/@\s]*@)?(?<host>[A-Za-z0-9.\-]+)') {
            $server = "$($Matches['scheme'].ToLowerInvariant())://$($Matches['host'].ToLowerInvariant())"
            $intune = $Matches['host'] -match '(?i)(^|\.)manage\.microsoft\.com$'
        }
        # A line with one of the three names and another form: said, and its part of the value stays empty. The server
        # line is not quoted, as an address can hold a name or a token.
        elseif ($line -match '^\s*MDM server:') { $serverOdd = $true; Add-ITFactProblem -List $Problems -Area 'Device' -Source $read.Path -Message 'The "MDM server:" line of profiles status -type enrollment is not an address with a scheme and a host, the form this module reads, so the server is not known. The line is not quoted, as an address can hold a token.' -Kind Unrecognised }
        elseif ($line -match '^\s*(Enrolled via DEP|MDM enrollment):') { Add-ITFactProblem -List $Problems -Area 'Device' -Source $read.Path -Message "The line '$(Format-ITFoundValue $line.Trim() 120)' of profiles status -type enrollment does not say Yes or No, the form this module reads, so it is not used." -Kind Unrecognised }
    }
    if ($null -eq $enrolled) {
        Add-ITFactProblem -List $Problems -Area 'Device' -Source $read.Path -Message 'profiles status -type enrollment printed no "MDM enrollment: Yes" or "No" line.' -Kind Unrecognised
        return New-ITFact -Name 'Management' -Status Unrecognised -Source $read.Path -Detail 'The output has no "MDM enrollment: Yes" or "No" line, the form this module reads.'
    }
    $through = $(if (-not $enrolled) { $null } elseif ($automated -eq $true) { 'AutomatedDeviceEnrollment' } elseif ($automated -eq $false) { 'User' } else { 'Unknown' })
    $words = $(if (-not $enrolled) { 'Not enrolled' } elseif ($intune -eq $true) { 'Enrolled in Intune' } elseif ($intune -eq $false) { 'Enrolled with another service' } else { 'Enrolled' })
    New-ITFact -Name 'Management' -Source "$($read.Path) (profiles status -type enrollment)" -Value ([pscustomobject]@{
            Enrolled     = $enrolled
            Through      = $through
            ThroughText  = $(switch ($through) { 'AutomatedDeviceEnrollment' { 'Automated Device Enrollment' } 'User' { 'Enrolled by the user or an administrator on the Mac' } 'Unknown' { 'Not recorded' } })
            UserApproved = $approved
            Server       = $server
            Intune       = $intune
            Text         = $words
        }) -Detail $(if ($enrolled -and $null -eq $server) { $(if ($serverOdd) { 'The "MDM server:" line of the output is not in the form this module reads, so whether the server is Intune''s is not known.' } else { 'The output names no MDM server, so whether it is Intune''s is not known.' }) })
}

function Get-ITMacEnrolledFact {
    <#
    .SYNOPSIS
        When the Mac was enrolled: the install date of the profile that holds the management (MDM) payload, from the
        filtered output of "profiles show -all" (commands/profiles.json).
    .DESCRIPTION
        The file is an object with a list of profiles for the computer ("_computerlevel") and one for each user. The
        profile with a payload of type com.apple.mdm is the one enrollment installed, and ProfileInstallDate is written
        as "2026-05-07 18:08:45 +0000". A re-enrollment installs it again, so this is the latest enrollment.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Session, [Parameter(Mandatory)][AllowEmptyCollection()] $Problems)
    $read = Read-ITMacJson -Session $Session -Path 'commands/profiles.json' -Request 'profiles show -all'
    if ($read.Error) { Add-ITFactProblem -List $Problems -Area 'Device' -Source $read.Path -Message $read.Error; return New-ITFact -Name 'Enrolled' -Status Unreadable -Source $read.Path -Detail $read.Error }
    if (-not $read.Found) { return New-ITFact -Name 'Enrolled' -Status NotFound -Detail $read.Reason }
    if ($read.Data -isnot [System.Management.Automation.PSCustomObject]) { return New-ITFact -Name 'Enrolled' -Status Unrecognised -Source $read.Path -Detail 'It does not hold an object with a list of profiles for the computer and for each user.' }
    # Profiles and payloads that are not objects: the management profile could be one of them.
    $odd = 0
    foreach ($owner in $read.Data.PSObject.Properties) {
        foreach ($installed in (Get-ITJsonArray $owner.Value)) {
            if ($installed -isnot [System.Management.Automation.PSCustomObject]) { $odd++; continue }
            $isMdm = $false
            foreach ($payload in (Get-ITJsonArray (Get-ITPropertyValue $installed 'ProfileItems'))) { if ($payload -isnot [System.Management.Automation.PSCustomObject]) { $odd++; continue }; if ((Get-ITPropertyValue $payload 'PayloadType') -ceq 'com.apple.mdm') { $isMdm = $true; break } }
            if (-not $isMdm) { continue }
            $raw = Get-ITPropertyValue $installed 'ProfileInstallDate'
            $parsed = [datetimeoffset]::MinValue
            $source = "$($read.Path) (ProfileInstallDate of the profile with the com.apple.mdm payload)"
            if ($raw -is [string] -and [datetimeoffset]::TryParseExact($raw.Trim(), 'yyyy-MM-dd HH:mm:ss zzz', [cultureinfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::None, [ref] $parsed)) {
                return New-ITFact -Name 'Enrolled' -Value $parsed.UtcDateTime -Source $source -Detail 'When the management profile was installed. Enrolling again installs it again, so this is the latest enrollment.'
            }
            Add-ITFactProblem -List $Problems -Area 'Device' -Source $read.Path -Message "ProfileInstallDate '$(Format-ITFoundValue $raw)' of the management profile is not in the form '2026-05-07 18:08:45 +0000'." -Kind Unrecognised
            return New-ITFact -Name 'Enrolled' -Status Unrecognised -Source $source -Detail "'$(Format-ITFoundValue $raw)' is not in the form '2026-05-07 18:08:45 +0000'."
        }
    }
    if ($odd -gt 0) {
        $oddText = "$odd profile(s) or payload(s) in the file are not objects, the form this module reads, and none of the others holds a management (com.apple.mdm) payload. So whether the Mac was enrolled cannot be told from this file."
        Add-ITFactProblem -List $Problems -Area 'Device' -Source $read.Path -Message $oddText -Kind Unrecognised
        return New-ITFact -Name 'Enrolled' -Status Unrecognised -Source $read.Path -Detail $oddText
    }
    New-ITFact -Name 'Enrolled' -Status NotFound -Source $read.Path -Detail 'No installed profile holds a management (com.apple.mdm) payload, so the Mac was not enrolled when the package was collected.'
}

function Get-ITMacCollectionFact {
    <#
    .SYNOPSIS
        How and when a Mac package was collected, by which account, and the collector version in it, in the shape the
        Windows collection facts have.
    .DESCRIPTION
        How is 'Mac': the collector's script ran on the Mac, by hand or as an Intune shell script, always as root.
        Intune's Collect diagnostics does not support macOS, so the report never says a Mac package was collected by it.
        Local holds what the collector's record says: who started it, its version and list date, when it ran, the
        counts by outcome, and every item that was not collected with the collector's reason. MdmReportCreated and
        MsInfoWrittenAt are Windows facts and are not made.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Session)
    $record = $Session.MacCollection
    $recordPath = "$($Session.MacPrefix)collection.json"
    $leaf = Split-Path -Path $Session.Path -Leaf
    $collected = $null
    if ($null -ne $Session.CollectedAtUtc -and $null -ne (Get-ITCollectionTime -Path $Session.Path)) { $collected = New-ITFact -Name 'CollectedUtc' -Value $Session.CollectedAtUtc -Source "the package name ($leaf)" }
    elseif ($record.StartedUtc -is [datetime]) { $collected = New-ITFact -Name 'CollectedUtc' -Value $record.StartedUtc -Source "$recordPath (startedUtc)" }
    else { $collected = New-ITFact -Name 'CollectedUtc' -Status NotFound -Source $recordPath -Detail 'The collector''s record has no start time this module reads.' }
    $account = $(if ($record.Account) { New-ITFact -Name 'Account' -Value $record.CollectedBy -Source $recordPath } else { New-ITFact -Name 'Account' -Status Unrecognised -Source $recordPath -Detail $record.CollectedBy })
    $versions = @(if ($record.CollectorVersion) { [pscustomobject]@{ Component = 'macOS collector'; Version = $record.CollectorVersion; Source = $recordPath } })
    [pscustomobject]@{
        How           = 'Mac'
        CollectedUtc  = $collected
        Account       = $account
        Local         = [pscustomobject]@{
            CollectedBy      = $record.CollectedBy
            RunBy            = $record.RunBy
            Account          = $record.Account
            Elevated         = $record.Elevated
            CollectorVersion = $record.CollectorVersion
            Draft            = $record.Draft
            ListDate         = $record.ListDate
            StartedUtc       = $record.StartedUtc
            FinishedUtc      = $record.FinishedUtc
            ConsoleUser      = $record.ConsoleUser
            Collected        = $record.Collected
            NotFound         = $record.NotFound
            Failed           = $record.Failed
            Skipped          = $record.Skipped
            TimedOut         = $record.TimedOut
            EndpointTest     = $record.EndpointTest
            AppleLogHours    = $record.AppleLogHours
            NotCollected     = @(foreach ($item in @($record.Items)) { if ($item.Outcome -cne 'Collected') { [pscustomobject]@{ Number = $item.Number; Type = $item.Type; Request = $item.Request; Outcome = $item.Outcome; Reason = $item.Reason } } })
            Unrecognised     = @($record.Unrecognised)
            Error            = $record.Error
        }
        Collections   = @()
        VersionsFound = $versions
        Limitations   = @($Session.Limitations)
    }
}
