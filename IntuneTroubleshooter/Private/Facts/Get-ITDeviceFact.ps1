function Get-ITDeviceFact {
    <#
    .SYNOPSIS
        The facts of the report headline: the device, and how and when the package was collected.
    .DESCRIPTION
        Each fact is an IntuneTroubleshooter.Fact (New-ITFact) with its value and source, or the reason it has none
        (docs/REPORT-SPEC.md, Device headline):
        - DeviceName: the package name ('DiagLogs-<device>-<time>' or 'LocalDiagLogs-<computer>-<time>'), else the
          msinfo32 report's System Name, else ipconfig's Host Name, else dsregcmd's Device Name. A package folder that was
          renamed has no device in its name, so the others are used. Other sources that disagree are named in Detail.
        - Manufacturer and Model: msinfo32 System Manufacturer and System Model.
        - SerialNumber: MDMDiagReport.xml SystemInformation/SerialNumber.
        - Windows: msinfo32 OS Name and Version, and MDMDiagReport.xml OSVersion (the full build).
        - TimeZone: the session's device time zone, else msinfo32's Time Zone (a display name).
        - Connection: ipconfig /all (Get-ITConnectionFact).
        - LastSignedInUser: LogonUI LastLoggedOnUser, which is the last user who signed in, not necessarily the one
          signed in when the logs were gathered.
        - Enrolled: the FirstSync Timestamp of the Intune enrollment (ProviderID 'MS DM Server') under
          HKLM\SOFTWARE\Microsoft\Enrollments, a FILETIME (Observed, not documented). A time before 2015 or after the
          collection is Unrecognised, never shown as a date.
        Collection facts: how (by Intune as SYSTEM, or on the device by IntuneTroubleshooter as the account in its
        record, or on the device with a record that could not be read), when, the module and collector versions found,
        and each collector collection with its mode and request as given and the files it left out of
        its ZIP. Why the package was collected is never stated.

        Every source is read on its own: one that fails is a problem with its name and message, and the facts it would
        have given are Unreadable.

        A package collected on the device since 19 December 2026 has the device details read from WMI
        (IntuneTroubleshooter-LocalCollection/device.json, Read-ITDeviceInfoInput) and no msinfo32 report unless
        -IncludeMsInfo was given. When device.json is there, it is read first, class by class:
        - DeviceName: Win32_ComputerSystem Name comes after the package name and before msinfo32's System Name.
        - Manufacturer and Model: Win32_ComputerSystem Manufacturer and Model.
        - Windows: Win32_OperatingSystem Caption (Name) and Version, and the build from MDMDiagReport.xml, else
          Win32_OperatingSystem BuildNumber.
        - SerialNumber: MDMDiagReport.xml first; when it has none, Win32_BIOS SerialNumber, said so in Detail (and that a
          32-character value is what a Cloud PC has, not a hardware serial).
        - MsInfoWrittenAt: the time device.json was captured, in UTC (yyyy-MM-ddTHH:mm:ssZ).
        Source names device.json and the WMI class. When msinfo32 is there too and gives another value, Detail names it.
        A class that could not be read is a problem (Read-ITDeviceInfoInput), and its facts come from msinfo32 as before,
        with Detail saying why WMI was not used. A package without device.json (every package from Intune) gets exactly
        the facts it got before.
    .PARAMETER MsInfo
        What Read-ITMsInfoInput returned; read here when not given.
    .PARAMETER Ipconfig
        What Read-ITIpconfigInput returned; read here when not given.
    .PARAMETER DeviceInfo
        What Read-ITDeviceInfoInput returned; read here when not given.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] $Session,
        $MsInfo,
        $Ipconfig,
        $DeviceInfo
    )
    $problems = New-Object 'System.Collections.Generic.List[object]'
    $catalog = $null
    try { $catalog = Get-ITFactCatalog -Name Device }
    catch {
        Add-ITFactProblem -List $problems -Area 'Device' -Source 'Data/Facts/Device.json' -Message (Get-ITErrorText $_)
        return [pscustomobject]@{ PSTypeName = 'IntuneTroubleshooter.DeviceFacts'; Device = $null; Collection = $null; Problems = $problems.ToArray() }
    }
    if ($null -eq $MsInfo) { $MsInfo = Read-ITMsInfoInput -Session $Session; foreach ($p in $MsInfo.Problems) { $problems.Add($p) } }
    if ($null -eq $Ipconfig) { $Ipconfig = Read-ITIpconfigInput -Session $Session; foreach ($p in $Ipconfig.Problems) { $problems.Add($p) } }
    if ($null -eq $DeviceInfo) { $DeviceInfo = Read-ITDeviceInfoInput -Session $Session; foreach ($p in $DeviceInfo.Problems) { $problems.Add($p) } }
    # The device details from WMI, when the package has them (a package collected on the device); else nothing, and
    # every fact below is made from msinfo32 exactly as for a package from Intune.
    $wmi = $(if ($DeviceInfo.Present) { $DeviceInfo })
    $msReport = $MsInfo.Report
    $reportUsable = $null -ne $msReport -and $msReport.SummaryFound
    $reportReason = $(if ($MsInfo.Reason) { $MsInfo.Reason } elseif ($null -ne $msReport -and -not $msReport.SummaryFound) { "The msinfo32 report $($msReport.SourceFile) has no System Summary this module recognises." } else { 'No msinfo32 report was read.' })
    $summaryFact = {
        param([string] $Name, [string] $Label)
        if (-not $reportUsable) { return New-ITFact -Name $Name -Status $(if ($MsInfo.Path -and -not $MsInfo.Report) { 'Unreadable' } else { 'NotFound' }) -Source $MsInfo.Path -Detail $reportReason }
        $item = $msReport.Summary[$Label]
        if ($null -eq $item -or -not $item.Value) { return New-ITFact -Name $Name -Status NotFound -Source $msReport.SourceFile -Detail "The System Summary of $($msReport.SourceFile) has no '$Label'." }
        New-ITFact -Name $Name -Value $item.Value -Source "$($msReport.SourceFile), line $($item.Line)"
    }
    $labels = $catalog.msinfo.summaryItems
    # A text value of a WMI class's single instance, trimmed, or nothing.
    $wmiText = {
        param($Class, [string] $Property)
        $value = $(if ($null -ne $Class.Row) { $Class.Row.$Property })
        if ($value -is [string] -and $value.Trim()) { $value.Trim() }
    }
    # A fact from WMI (device.json) when the class gives it, noting what msinfo32 gives when that differs; else the
    # msinfo32 fact ($Fallback), with why WMI was not used.
    $wmiFact = {
        param([string] $Name, [string] $ClassName, [string] $Property, $Fallback)
        $class = Get-ITDeviceInfoClass -DeviceInfo $wmi -Class $ClassName
        $problem = $class.Problem
        if ($null -ne $class.Part) {
            $value = & $wmiText $class $Property
            if ($value) {
                $differs = $(if ($Fallback.Status -eq 'Found' -and ([string]$Fallback.Value).Trim() -cne $value) { "Other sources differ: $($Fallback.Source) gives '$(Format-ITFoundValue $Fallback.Value)'." })
                return New-ITFact -Name $Name -Value $value -Source "$($wmi.Path) (WMI $ClassName.$Property)" -Detail $differs
            }
            $problem = "$ClassName in $($wmi.Path) has no $Property."
        }
        if ($Fallback.Status -eq 'Found') { return New-ITFact -Name $Name -Value $Fallback.Value -Source $Fallback.Source -Detail "Not from WMI: $problem" }
        New-ITFact -Name $Name -Status $(if ($null -ne $class.Part) { 'NotFound' } else { $class.Status }) -Source $wmi.Path -Detail "$problem $($Fallback.Detail)".Trim()
    }

    # MDMDiagReport.xml: serial number, OS version, report time.
    $report = $null
    $reportProblem = $null
    try {
        $report = Get-ITSourceData -Session $Session -Name 'Xml:MDMDiagReport'
        $errors = @((Get-ITSourceStatus -Session $Session -Name 'Xml:MDMDiagReport').Errors)
        if ($errors.Count) { $reportProblem = $errors -join '; '; Add-ITFactProblem -List $problems -Area 'Device' -Source 'Xml:MDMDiagReport' -Message $reportProblem }
    }
    catch { $reportProblem = Get-ITErrorText $_; Add-ITFactProblem -List $problems -Area 'Device' -Source 'Xml:MDMDiagReport' -Message $reportProblem }
    $reportFile = $null
    try { $files = @((Get-ITSourceStatus -Session $Session -Name 'Xml:MDMDiagReport').Files); if ($files.Count) { $reportFile = $files[0] } }
    catch { Add-ITFactProblem -List $problems -Area 'Device' -Source 'Xml:MDMDiagReport' -Message (Get-ITErrorText $_) }
    $systemInfo = $null
    if ($report -is [System.Xml.XmlDocument] -and $null -ne $report.DocumentElement) { $systemInfo = $report.DocumentElement.SelectSingleNode('SystemInformation') }
    $reportFact = {
        param([string] $Name, [string] $Element)
        if ($null -eq $report) { return New-ITFact -Name $Name -Status $(if ($reportProblem) { 'Unreadable' } else { 'NotFound' }) -Source 'MDMDiagReport.xml' -Detail $(if ($reportProblem) { "MDMDiagReport.xml could not be read: $reportProblem" } else { 'The package has no MDMDiagReport.xml.' }) }
        $node = $(if ($null -ne $systemInfo) { $systemInfo.SelectSingleNode($Element) })
        if ($null -eq $node -or -not $node.InnerText.Trim()) { return New-ITFact -Name $Name -Status NotFound -Source $reportFile -Detail "MDMDiagReport.xml has no SystemInformation/$Element." }
        New-ITFact -Name $Name -Value $node.InnerText.Trim() -Source "$reportFile (SystemInformation/$Element)"
    }

    # Device name.
    $names = New-Object 'System.Collections.Generic.List[object]'
    $leaf = Split-Path -Path $Session.Path -Leaf
    $packageMatch = [regex]::Match($leaf, $catalog.packageName)
    if ($packageMatch.Success) { $names.Add([pscustomobject]@{ Value = $packageMatch.Groups['device'].Value; Source = "the package name ($leaf)" }) }
    if ($null -ne $wmi) {
        $wmiName = & $wmiText (Get-ITDeviceInfoClass -DeviceInfo $wmi -Class 'Win32_ComputerSystem') 'Name'
        if ($wmiName) { $names.Add([pscustomobject]@{ Value = $wmiName; Source = "$($wmi.Path) (WMI Win32_ComputerSystem.Name)" }) }
    }
    if ($null -ne $msReport -and $msReport.SystemName) { $names.Add([pscustomobject]@{ Value = $msReport.SystemName; Source = "$($msReport.SourceFile) (System Name)" }) }
    if ($null -ne $Ipconfig.Ipconfig -and $Ipconfig.Ipconfig.HostName) { $names.Add([pscustomobject]@{ Value = $Ipconfig.Ipconfig.HostName; Source = "$($Ipconfig.Path) (Host Name)" }) }
    try {
        $dsreg = Get-ITSourceData -Session $Session -Name 'Command:Dsregcmd'
        if ($null -ne $dsreg) {
            $values = Get-ITPropertyValue $dsreg 'Values'
            $dsregName = $(if ($null -ne $values -and $values.Contains('Device Name')) { [string]$values['Device Name'] })
            if ($dsregName) { $names.Add([pscustomobject]@{ Value = $dsregName; Source = 'dsregcmd /status (Device Name)' }) }
        }
    }
    catch { Add-ITFactProblem -List $problems -Area 'Device' -Source 'Command:Dsregcmd' -Message (Get-ITErrorText $_) }
    $deviceName = $null
    if ($names.Count -eq 0) { $deviceName = New-ITFact -Name 'DeviceName' -Status NotFound -Detail $(if ($null -ne $wmi) { 'Not in the package name, the device details from WMI, the msinfo32 report, ipconfig /all or dsregcmd /status.' } else { 'Not in the package name, the msinfo32 report, ipconfig /all or dsregcmd /status.' }) }
    else {
        $first = $names[0]
        $short = { param([string] $Text) $Text.Split('.')[0].ToUpperInvariant() }
        $others = @(foreach ($other in $names) { if ((& $short $other.Value) -ne (& $short $first.Value)) { "$($other.Source) gives '$(Format-ITFoundValue $other.Value)'" } })
        $deviceName = New-ITFact -Name 'DeviceName' -Value $first.Value -Source $first.Source -Detail $(if ($others.Count) { "Other sources differ: $($others -join '; ')." })
    }

    # Windows version.
    $osName = & $summaryFact 'OsName' $labels.osName
    $osVersion = & $summaryFact 'OsVersion' $labels.osVersion
    $build = & $reportFact 'OsBuild' 'OSVersion'
    $windows = $null
    $osClass = $(if ($null -ne $wmi) { Get-ITDeviceInfoClass -DeviceInfo $wmi -Class 'Win32_OperatingSystem' })
    $caption = $(if ($null -ne $osClass) { & $wmiText $osClass 'Caption' })
    if ($caption) {
        # Win32_OperatingSystem: Caption and Version (msinfo32's OS Name and Version are made from them; its Version
        # adds ' Build <BuildNumber>'). The build: MDMDiagReport.xml's, which has the revision, else BuildNumber.
        $wmiVersion = & $wmiText $osClass 'Version'
        $wmiBuild = & $wmiText $osClass 'BuildNumber'
        $buildFromWmi = $build.Status -ne 'Found' -and $wmiBuild
        $sources = @("$($wmi.Path) (WMI Win32_OperatingSystem: Caption, Version$(if ($buildFromWmi) { ', BuildNumber' }))")
        if ($build.Status -eq 'Found') { $sources += $build.Source }
        $differs = @()
        if ($osName.Status -eq 'Found' -and ([string]$osName.Value).Trim() -cne $caption) { $differs += "$($osName.Source) gives '$(Format-ITFoundValue $osName.Value)'" }
        if ($osVersion.Status -eq 'Found' -and $wmiVersion) {
            $msVersion = ([string]$osVersion.Value).Trim()
            if ($msVersion -cne $wmiVersion -and $msVersion -cne "$wmiVersion Build $wmiBuild") { $differs += "$($osVersion.Source) gives '$(Format-ITFoundValue $osVersion.Value)'" }
        }
        $windows = New-ITFact -Name 'Windows' -Value ([pscustomobject]@{ Name = $caption; Version = $wmiVersion; Build = $(if ($build.Status -eq 'Found') { $build.Value } elseif ($wmiBuild) { $wmiBuild }) }) -Source ($sources -join '; ') -Detail $(if ($differs.Count) { "Other sources differ: $($differs -join '; ')." })
    }
    elseif ($osName.Status -eq 'Found' -or $build.Status -eq 'Found') {
        # msinfo32 writes the version with the build after it ('10.0.26100 Build 26100'; the word is in the display
        # language), which repeats the version's last part. Split it, as WMI gives the two apart, or the report shows the
        # build twice. MDMDiagReport.xml's build comes first, because it has the revision. Any other text stays as it is.
        $versionText = $osVersion.Value
        $versionBuild = $null
        if (([string]$versionText).Trim() -match '^(\d+\.\d+\.(\d+))\s+\D*\b\2$') { $versionText = $Matches[1]; $versionBuild = $Matches[2] }
        $windows = New-ITFact -Name 'Windows' -Value ([pscustomobject]@{ Name = $osName.Value; Version = $versionText; Build = $(if ($build.Status -eq 'Found') { $build.Value } else { $versionBuild }) }) -Source ((@($osName, $build) | Where-Object { $_.Status -eq 'Found' } | ForEach-Object { $_.Source }) -join '; ')
        if ($null -ne $osClass) { $windows.Detail = "Not from WMI: $(if ($osClass.Problem) { $osClass.Problem } else { "Win32_OperatingSystem in $($wmi.Path) has no Caption." })" }
    }
    elseif ($null -ne $osClass) {
        $osProblem = $(if ($osClass.Problem) { $osClass.Problem } else { "Win32_OperatingSystem in $($wmi.Path) has no Caption." })
        $windows = New-ITFact -Name 'Windows' -Status $(if ($null -ne $osClass.Part) { 'NotFound' } else { $osClass.Status }) -Source $wmi.Path -Detail "$osProblem $($osName.Detail) $($build.Detail)".Trim()
    }
    else { $windows = New-ITFact -Name 'Windows' -Status $osName.Status -Source $osName.Source -Detail "$($osName.Detail) $($build.Detail)".Trim() }

    # Time zone.
    $timeZone = $null
    if ($null -ne $Session.TimeZone -and $Session.TimeZone.Id) { $timeZone = New-ITFact -Name 'TimeZone' -Value $Session.TimeZone.Id -Source $Session.TimeZone.Source }
    else {
        $zone = & $summaryFact 'TimeZone' $labels.timeZone
        if ($zone.Status -eq 'Found') { $timeZone = New-ITFact -Name 'TimeZone' -Value $zone.Value -Source $zone.Source -Detail 'A display name from msinfo32; the package holds no time zone ID, so log times are not converted to UTC.' }
        else { $timeZone = New-ITFact -Name 'TimeZone' -Status NotFound -Detail 'Not in DiagnosticsFrameworkData.json, a collector record, the local collection record or the msinfo32 report.' }
    }

    # Connection.
    $connection = $null
    if ($null -eq $Ipconfig.Ipconfig -or -not $Ipconfig.Ipconfig.Recognised) {
        $connection = New-ITFact -Name 'Connection' -Status $(if ($null -ne $Ipconfig.Ipconfig) { 'Unrecognised' } elseif ($Ipconfig.Path) { 'Unreadable' } else { 'NotFound' }) -Source $Ipconfig.Path -Detail $Ipconfig.Reason
    }
    else {
        try { $connection = Get-ITConnectionFact -Ipconfig $Ipconfig.Ipconfig -SourceFile $Ipconfig.Path }
        catch {
            Add-ITFactProblem -List $problems -Area 'Device' -Source $Ipconfig.Path -Message (Get-ITErrorText $_)
            $connection = New-ITFact -Name 'Connection' -Status Unreadable -Source $Ipconfig.Path -Detail (Get-ITErrorText $_)
        }
    }

    # Last signed-in user.
    $lastUser = $null
    try {
        $settings = $catalog.registry.logonUi
        $sourceName = Find-ITFactSourceName -Session $Session -Pattern $settings.source
        if (-not $sourceName) { $lastUser = New-ITFact -Name 'LastSignedInUser' -Status NotFound -Detail 'The package has no export of the LogonUI registry key.' }
        else {
            $registry = Get-ITSourceData -Session $Session -Name $sourceName
            $errors = @((Get-ITSourceStatus -Session $Session -Name $sourceName).Errors)
            foreach ($text in $errors) { Add-ITFactProblem -List $problems -Area 'Device' -Source $sourceName -Message $text }
            $user = Get-ITRegistryValue -Registry $registry -Path $settings.key -Name $settings.user
            $display = Get-ITRegistryValue -Registry $registry -Path $settings.key -Name $settings.displayName
            if ($user -is [string] -and $user) {
                $lastUser = New-ITFact -Name 'LastSignedInUser' -Value ([pscustomobject]@{ User = $user; DisplayName = $(if ($display -is [string]) { $display }) }) -Source "$sourceName ($($settings.user))" -Detail 'The last user who signed in, not necessarily the one signed in when the logs were gathered.'
            }
            elseif ($null -ne $user) { $lastUser = New-ITFact -Name 'LastSignedInUser' -Status Unrecognised -Source $sourceName -Detail "$($settings.user) is not text: '$(Format-ITFoundValue $user)'." }
            elseif ($errors.Count) { $lastUser = New-ITFact -Name 'LastSignedInUser' -Status Unreadable -Source $sourceName -Detail ($errors -join '; ') }
            else { $lastUser = New-ITFact -Name 'LastSignedInUser' -Status NotFound -Source $sourceName -Detail "The LogonUI key has no $($settings.user) value." }
        }
    }
    catch {
        Add-ITFactProblem -List $problems -Area 'Device' -Source 'LogonUI' -Message (Get-ITErrorText $_)
        $lastUser = New-ITFact -Name 'LastSignedInUser' -Status Unreadable -Detail (Get-ITErrorText $_)
    }

    $enrolled = Get-ITEnrolledFact -Session $Session -Catalog $catalog -Problems $problems
    $collection = Get-ITCollectionFact -Session $Session -Report $report -ReportFile $reportFile -MsInfo $msReport -DeviceInfo $wmi -Problems $problems

    # Make and model: WMI first when the package has it, else msinfo32.
    $manufacturer = & $summaryFact 'Manufacturer' $labels.manufacturer
    $model = & $summaryFact 'Model' $labels.model
    if ($null -ne $wmi) {
        $manufacturer = & $wmiFact 'Manufacturer' 'Win32_ComputerSystem' 'Manufacturer' $manufacturer
        $model = & $wmiFact 'Model' 'Win32_ComputerSystem' 'Model' $model
    }

    # Serial number: MDMDiagReport.xml, else (a package collected on the device without elevation, or before 20 December
    # 2026, has no MDM report) the BIOS's, from WMI.
    $serial = & $reportFact 'SerialNumber' 'SerialNumber'
    if ($null -ne $wmi -and $serial.Status -ne 'Found') {
        $bios = Get-ITDeviceInfoClass -DeviceInfo $wmi -Class 'Win32_BIOS'
        $biosSerial = & $wmiText $bios 'SerialNumber'
        if ($biosSerial) {
            $cloud = $(if ($biosSerial.Length -eq 32) { ' A 32-character value is what a Cloud PC has: it is not a hardware serial number.' })
            $serial = New-ITFact -Name 'SerialNumber' -Value $biosSerial -Source "$($wmi.Path) (WMI Win32_BIOS.SerialNumber)" -Detail "The serial number the BIOS reports, read from WMI, because MDMDiagReport.xml gives none: $($serial.Detail)$cloud"
        }
        else {
            $biosProblem = $(if ($bios.Problem) { $bios.Problem } else { "Win32_BIOS in $($wmi.Path) has no SerialNumber." })
            $serial = New-ITFact -Name 'SerialNumber' -Status $serial.Status -Source $serial.Source -Detail "$($serial.Detail) $biosProblem".Trim()
        }
    }

    [pscustomobject]@{
        PSTypeName = 'IntuneTroubleshooter.DeviceFacts'
        Device     = [pscustomobject]@{
            DeviceName       = $deviceName
            Manufacturer     = $manufacturer
            Model            = $model
            SerialNumber     = $serial
            Windows          = $windows
            TimeZone         = $timeZone
            Connection       = $connection
            LastSignedInUser = $lastUser
            Enrolled         = $enrolled
        }
        Collection = $collection
        Problems   = $problems.ToArray()
    }
}

function Get-ITEnrolledFact {
    <#
    .SYNOPSIS
        When the device enrolled in Intune: the FirstSync Timestamp of the Intune enrollment.
    .DESCRIPTION
        Read from the export of HKLM\SOFTWARE\Microsoft\Enrollments, else from the MDM registry dump. The enrollment is
        the key whose ProviderID is one of Device.json intuneProviderIds. Timestamp is read as a FILETIME (8 bytes,
        little-endian): Observed in the packages, not documented, so a value of another length or outside 2015 to the
        collection time (plus the allowance in Device.json) is Unrecognised with the bytes quoted. More than one Intune
        enrollment with different times is NotDetermined, with each time.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Session, [Parameter(Mandatory)] $Catalog, [Parameter(Mandatory)][AllowEmptyCollection()] $Problems)
    $settings = $Catalog.registry.enrollments
    $providers = @($Catalog.intuneProviderIds | ForEach-Object { [string]$_ })
    $candidates = @()
    $sourceName = Find-ITFactSourceName -Session $Session -Pattern $settings.source
    if ($sourceName) { $candidates += $sourceName }
    $candidates += 'Registry:MdmDump'
    $latest = Add-ITTimeSpan -Time $(if ($null -ne $Session.CollectedAtUtc) { $Session.CollectedAtUtc } else { [datetime]::UtcNow }) -Minutes (1440 * [double]$Catalog.plausibleYears.afterCollectionDays)
    $earliest = [datetime]::new([int]$Catalog.plausibleYears.first, 1, 1, 0, 0, 0, [DateTimeKind]::Utc)
    foreach ($name in $candidates) {
        try {
            $registry = Get-ITSourceData -Session $Session -Name $name
            foreach ($text in @((Get-ITSourceStatus -Session $Session -Name $name).Errors)) { Add-ITFactProblem -List $Problems -Area 'Device' -Source $name -Message $text }
            if ($null -eq $registry) { continue }
            $root = ConvertTo-ITRegistryPath -Path $settings.key
            $found = New-Object 'System.Collections.Generic.List[object]'
            foreach ($key in @(Get-ITRegistryKey -Registry $registry -Path $root -Recurse)) {
                $relative = $key.Path.Substring([Math]::Min($key.Path.Length, $root.Length)).TrimStart('\')
                if (-not $relative -or $relative.Contains('\')) { continue }
                $provider = $null
                $value = $null
                if ($key.Values.TryGetValue($settings.providerId, [ref] $value)) { $provider = $value.Data }
                if ($providers -notcontains [string]$provider) { continue }
                $stamp = Get-ITRegistryValue -Registry $registry -Path "$($key.Path)\$($settings.firstSyncKey)" -Name $settings.firstSyncValue
                $found.Add([pscustomobject]@{ Id = $relative; Stamp = $stamp; Path = "$($key.Path)\$($settings.firstSyncKey)" })
            }
            if ($found.Count -eq 0) { continue }
            $times = New-Object 'System.Collections.Generic.List[object]'
            foreach ($entry in $found) {
                if ($null -eq $entry.Stamp) { continue }
                if ($entry.Stamp -isnot [byte[]] -or $entry.Stamp.Length -ne 8) {
                    $shown = $(if ($entry.Stamp -is [byte[]]) { ($entry.Stamp | ForEach-Object { '{0:x2}' -f $_ }) -join ',' } else { [string]$entry.Stamp })
                    return New-ITFact -Name 'Enrolled' -Status Unrecognised -Source "$name ($($entry.Path)\$($settings.firstSyncValue))" -Detail "Timestamp is not 8 bytes of a FILETIME: '$(Format-ITFoundValue $shown)'."
                }
                $ticks = [BitConverter]::ToInt64($entry.Stamp, 0)
                $time = $null
                # A number past the last FILETIME a DateTime holds is not converted: it is no time, and is quoted below.
                if ($ticks -gt 0 -and $ticks -le [datetime]::MaxValue.ToFileTimeUtc()) { $time = [datetime]::FromFileTimeUtc($ticks) }
                if ($null -eq $time -or $time -lt $earliest -or $time -gt $latest) {
                    return New-ITFact -Name 'Enrolled' -Status Unrecognised -Source "$name ($($entry.Path)\$($settings.firstSyncValue))" -Detail "Timestamp $((($entry.Stamp | ForEach-Object { '{0:x2}' -f $_ }) -join ',')) is not a time between $($earliest.Year) and the collection."
                }
                $times.Add([pscustomobject]@{ Time = $time; Path = $entry.Path })
            }
            if ($times.Count -eq 0) { return New-ITFact -Name 'Enrolled' -Status NotFound -Source $name -Detail "The Intune enrollment has no $($settings.firstSyncKey)\$($settings.firstSyncValue) value." }
            $distinct = @($times | ForEach-Object { $_.Time } | Sort-Object -Unique)
            if ($distinct.Count -gt 1) {
                return New-ITFact -Name 'Enrolled' -Status NotDetermined -Source $name -Detail "$($times.Count) Intune enrollments have different first sync times: $((@($distinct | ForEach-Object { $_.ToString('yyyy-MM-ddTHH:mm:ssZ', [cultureinfo]::InvariantCulture) })) -join ', ')."
            }
            return New-ITFact -Name 'Enrolled' -Value $distinct[0] -Source "$name ($($times[0].Path)\$($settings.firstSyncValue))" -Detail 'The time of the first sync of the Intune enrollment (FirstSync Timestamp, read as a FILETIME: observed, not documented).'
        }
        catch {
            Add-ITFactProblem -List $Problems -Area 'Device' -Source $name -Message (Get-ITErrorText $_)
            return New-ITFact -Name 'Enrolled' -Status Unreadable -Source $name -Detail (Get-ITErrorText $_)
        }
    }
    New-ITFact -Name 'Enrolled' -Status NotFound -Detail 'No Intune enrollment (ProviderID MS DM Server) was found in the Enrollments export or the MDM registry dump.'
}

function ConvertTo-ITDroppedFile {
    <#
    .SYNOPSIS
        The files the Autopilot collector left out of its ZIP (dropped[] of collector.json), each with the reason.
    .DESCRIPTION
        Why is what the reason means (docs/COLLECTOR.md, Schema): the collector writes TooLarge, SizeCap and
        SnapshotLimit. Another reason keeps what was found, has no Why and is an Unrecognised problem, once for each
        reason and collection. InZip is true when files[] lists the same path: a log that grew past the size limit after
        it was first copied is dropped, and the part copied before stays in the ZIP.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Manifest, [Parameter(Mandatory)][string] $Source, [Parameter(Mandatory)][AllowEmptyCollection()] $Problems)
    $why = @{
        TooLarge      = 'Larger than the collector copies (64 MB for one file, unless its settings say otherwise)'
        SizeCap       = 'Removed to keep the ZIP under its size limit'
        SnapshotLimit = 'Replaced by a later network snapshot, at the limit on their number'
    }
    $kept = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($file in @($Manifest.Files)) { if ($null -ne $file) { $null = $kept.Add([string]$file.Path) } }
    $unknown = [ordered]@{}
    foreach ($entry in @($Manifest.Dropped)) {
        if ($null -eq $entry) { continue }
        $known = @(if ($entry.Reason) { $why.Keys | Where-Object { $_ -ceq $entry.Reason } })
        if ($known.Count -eq 0) { $unknown[[string]$entry.Reason] = 1 + [int]$unknown[[string]$entry.Reason] }
        [pscustomobject]@{
            Path       = $entry.Path
            Reason     = $entry.Reason
            Why        = $(if ($known.Count) { $why[$known[0]] })
            DroppedUtc = $entry.DroppedUtc
            InZip      = $kept.Contains([string]$entry.Path)
        }
    }
    foreach ($reason in $unknown.Keys) {
        $found = $(if ($reason) { "the reason '$(Format-ITFoundValue $reason)'" } else { 'no reason' })
        Add-ITFactProblem -List $Problems -Area 'Collection' -Source $Source -Kind Unrecognised -Message "$($unknown[$reason]) item(s) of dropped[] have $found, which this module version does not know (TooLarge, SizeCap, SnapshotLimit)."
    }
}

function Get-ITCollectionFact {
    <#
    .SYNOPSIS
        How and when the package was collected, by which account, and the module and collector versions in it.
    .DESCRIPTION
        MsInfoWrittenAt is when msinfo32 wrote its report, as it wrote it (the device's date format and local time). For
        a package with the device details read from WMI (-DeviceInfo, device.json), it is when they were read, in UTC
        (yyyy-MM-ddTHH:mm:ssZ), and Detail gives msinfo32's time too when the package has its report.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] $Session,
        [AllowNull()] $Report,
        [AllowNull()][string] $ReportFile,
        [AllowNull()] $MsInfo,
        # What Read-ITDeviceInfoInput returned, when the package has device.json; else nothing.
        [AllowNull()] $DeviceInfo,
        [Parameter(Mandatory)][AllowEmptyCollection()] $Problems
    )
    $local = $(if ($Session.PSObject.Properties['LocalCollection']) { $Session.LocalCollection })
    $hasRecord = [bool]@($Session.Listing.Items | Where-Object { $_.Name -ceq $script:ITLocalRecordFolder }).Count
    $how = $(if ($null -ne $local) { 'Local' } elseif ($hasRecord) { 'LocalUnreadable' } else { 'Intune' })
    $leaf = Split-Path -Path $Session.Path -Leaf

    $collected = $null
    # The session takes the time from the record when the package's name has none (New-ITSession).
    if ($null -ne $Session.CollectedAtUtc -and $null -ne (Get-ITCollectionTime -Path $Session.Path)) { $collected = New-ITFact -Name 'CollectedUtc' -Value $Session.CollectedAtUtc -Source "the package name ($leaf)" }
    elseif ($null -ne $local -and $null -ne $local.StartedUtc) { $collected = New-ITFact -Name 'CollectedUtc' -Value $local.StartedUtc -Source "$($script:ITLocalRecordFolder)/collection.json (startedUtc)" }
    else { $collected = New-ITFact -Name 'CollectedUtc' -Status NotFound -Detail "The package name ($leaf) has no time ('<name>-yyyyMMddTHHmmssZ'); see the MDM report time." }

    $reportTime = $null
    $node = $(if ($Report -is [System.Xml.XmlDocument] -and $null -ne $Report.DocumentElement) { $Report.DocumentElement.SelectSingleNode('SystemInformation/ReportCreationTime') })
    if ($null -eq $node -or -not $node.InnerText.Trim()) { $reportTime = New-ITFact -Name 'MdmReportCreated' -Status NotFound -Source $ReportFile -Detail 'MDMDiagReport.xml has no SystemInformation/ReportCreationTime.' }
    else {
        $text = $node.InnerText.Trim()
        $match = [regex]::Match($text, '^[A-Za-z]+, (?<date>\d{1,2} [A-Za-z]+ \d{4})-+(?<time>\d{1,2}:\d{2}:\d{2}) \(UTC\)$')
        $parsed = [datetime]::MinValue
        $styles = [System.Globalization.DateTimeStyles]'AssumeUniversal, AdjustToUniversal'
        if ($match.Success -and [datetime]::TryParseExact("$($match.Groups['date'].Value) $($match.Groups['time'].Value)", 'd MMMM yyyy H:mm:ss', [cultureinfo]::InvariantCulture, $styles, [ref] $parsed)) {
            $reportTime = New-ITFact -Name 'MdmReportCreated' -Value ([datetime]::SpecifyKind($parsed, [DateTimeKind]::Utc)) -Source "$ReportFile (SystemInformation/ReportCreationTime)"
        }
        else {
            $reportTime = New-ITFact -Name 'MdmReportCreated' -Status Unrecognised -Source "$ReportFile (SystemInformation/ReportCreationTime)" -Detail "'$(Format-ITFoundValue $text)' is not in the form 'Thursday, 26 November 2026--09:43:25 (UTC)'."
            Add-ITFactProblem -List $Problems -Area 'Collection' -Source $ReportFile -Message "ReportCreationTime '$(Format-ITFoundValue $text)' is not in a recognised form." -Kind Unrecognised
        }
    }

    $account = $null
    switch ($how) {
        'Intune' { $account = New-ITFact -Name 'Account' -Value 'SYSTEM (collected by Intune)' -Source 'the package layout (no IntuneTroubleshooter-LocalCollection record)' }
        'Local' {
            if ($local.Account) { $account = New-ITFact -Name 'Account' -Value $local.CollectedBy -Source "$($script:ITLocalRecordFolder)/collection.json" }
            else { $account = New-ITFact -Name 'Account' -Status Unrecognised -Source "$($script:ITLocalRecordFolder)/collection.json" -Detail $local.CollectedBy }
        }
        default { $account = New-ITFact -Name 'Account' -Status Unreadable -Source "$($script:ITLocalRecordFolder)/collection.json" -Detail 'Collected on the device, but the record of the collection could not be read; the account is unknown and it was not Intune.' }
    }

    $collections = New-Object 'System.Collections.Generic.List[object]'
    $versions = New-Object 'System.Collections.Generic.List[object]'
    try {
        foreach ($supplement in @(Get-ITSessionSupplement -Session $Session)) {
            $manifest = $supplement.Manifest
            $collections.Add([pscustomobject]@{
                    Path             = $supplement.DisplayPath
                    CollectorVersion = $manifest.CollectorVersion
                    Mode             = $manifest.Mode
                    ModeReason       = $manifest.ModeReason
                    Request          = $manifest.Request
                    DailyUseHours    = $manifest.DailyUseHours
                    StartedUtc       = $manifest.StartedUtc
                    CompletedUtc     = $manifest.CompletedUtc
                    CompletionReason = $manifest.CompletionReason
                    Boots            = @($manifest.Boots).Count
                    Warnings         = @($manifest.Warnings)
                    Dropped          = @(ConvertTo-ITDroppedFile -Manifest $manifest -Source "$($supplement.DisplayPath)/collector.json" -Problems $Problems)
                })
            if ($manifest.CollectorVersion) { $versions.Add([pscustomobject]@{ Component = 'Autopilot collector'; Version = $manifest.CollectorVersion; Source = "$($supplement.DisplayPath)/collector.json" }) }
        }
        foreach ($nested in $Session.Nested) {
            if ($nested.Kind -eq 'Supplement' -and $nested.Problem) { Add-ITFactProblem -List $Problems -Area 'Collection' -Source $nested.DisplayPath -Message $nested.Problem }
        }
    }
    catch { Add-ITFactProblem -List $Problems -Area 'Collection' -Source 'Supplement:Collector' -Message (Get-ITErrorText $_) }
    if ($null -ne $local -and $local.ModuleVersion) { $versions.Add([pscustomobject]@{ Component = 'IntuneTroubleshooter module'; Version = $local.ModuleVersion; Source = "$($script:ITLocalRecordFolder)/collection.json" }) }

    $localDetail = $null
    if ($null -ne $local) {
        $localDetail = [pscustomobject]@{
            CollectedBy   = $local.CollectedBy
            Account       = $local.Account
            Elevated      = $local.Elevated
            ModuleVersion = $local.ModuleVersion
            ListDate      = $local.ListDate
            StartedUtc    = $local.StartedUtc
            FinishedUtc   = $local.FinishedUtc
            Collected     = $local.Collected
            NotFound      = $local.NotFound
            Failed        = $local.Failed
            Skipped       = $local.Skipped
            TimedOut      = $local.TimedOut
            EndpointTest  = $local.EndpointTest
            IncludeAutopilot = Get-ITPropertyValue $local 'IncludeAutopilot'
            IncludeTpm    = Get-ITPropertyValue $local 'IncludeTpm'
            AutopilotFailed = Get-ITPropertyValue $local 'AutopilotFailed'
            NotCollected  = @(foreach ($item in @($local.Items)) { if ($item.Outcome -ne 'Collected') { [pscustomobject]@{ Number = $item.Number; Type = $item.Type; Request = $item.Request; Outcome = $item.Outcome; Reason = $item.Reason } } })
            Unrecognised  = @($local.Unrecognised)
            Error         = $local.Error
        }
    }

    $written = $(if ($null -ne $MsInfo -and $MsInfo.WrittenAt) { New-ITFact -Name 'MsInfoWrittenAt' -Value $MsInfo.WrittenAt -Source $MsInfo.SourceFile -Detail 'As written by msinfo32, in the device''s date format and local time.' } else { New-ITFact -Name 'MsInfoWrittenAt' -Status NotFound -Detail 'No msinfo32 report header was read.' })
    if ($null -ne $DeviceInfo -and $DeviceInfo.Present) {
        $captured = $(if ($null -ne $DeviceInfo.Info -and -not $DeviceInfo.Info.Error) { $DeviceInfo.Info.CapturedUtc })
        $msinfoNote = $(if ($written.Status -eq 'Found') { " msinfo32 wrote its report ($($written.Source)) at '$(Format-ITFoundValue $written.Value)', in the device's date format and local time." })
        if ($null -ne $captured) {
            $written = New-ITFact -Name 'MsInfoWrittenAt' -Value ([datetime]$captured).ToString('yyyy-MM-ddTHH:mm:ssZ', [cultureinfo]::InvariantCulture) -Source "$($DeviceInfo.Path) (capturedUtc)" -Detail "When the device details were read from WMI, in UTC.$msinfoNote"
        }
        elseif ($written.Status -eq 'Found') { $written.Detail = "$($written.Detail) The time the device details were read from WMI is not known: $(if ($DeviceInfo.Reason) { $DeviceInfo.Reason } else { "$($DeviceInfo.Path) has no capturedUtc this module recognises." })" }
        else { $written = New-ITFact -Name 'MsInfoWrittenAt' -Status $(if ($DeviceInfo.Reason) { 'Unreadable' } else { 'Unrecognised' }) -Source $DeviceInfo.Path -Detail $(if ($DeviceInfo.Reason) { $DeviceInfo.Reason } else { "$($DeviceInfo.Path) has no capturedUtc this module recognises." }) }
    }

    [pscustomobject]@{
        How              = $how
        CollectedUtc     = $collected
        Account          = $account
        MdmReportCreated = $reportTime
        MsInfoWrittenAt  = $written
        Local            = $localDetail
        Collections      = $collections.ToArray()
        VersionsFound    = $versions.ToArray()
        Limitations      = @($Session.Limitations)
    }
}
