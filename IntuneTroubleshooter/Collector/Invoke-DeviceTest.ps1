<#
.SYNOPSIS
Tests a device for the Autopilot collector: the Microsoft endpoints, the network settings and Delivery Optimization.

.DESCRIPTION
The heavy part of the collector, kept here so that the Intune platform script stays small (ADR-0021). The collector
(collector/Start-IntuneTroubleshooterCollector.ps1) downloads the pinned IntuneTroubleshooter package and runs this file
from its own copy, as SYSTEM, in a Windows PowerShell 5.1 process of its own. New-IntuneDiagnosticPackage uses the same
functions on the device it runs on (Import-ITDeviceTest), so the endpoint list and the probes are written once.

It writes one file for each test into OutputPath, and result.json last:
  connectivity.json           a name lookup, a connection, a TLS handshake and one unauthenticated request to each
                              Microsoft endpoint Intune, Autopilot, Microsoft Entra join and Delivery Optimization need
  network.json                the adapters that are up, with their addresses, gateways and DNS servers
  delivery-optimization.json  what Windows' own Delivery Optimization cmdlets report
  result.json                 what each test did, and the faults on the way
Each test runs on its own: one that fails is recorded with its reason and the next one still runs. Nothing on the device is
changed, and nothing but the endpoint test sends traffic: no credentials and no device or user data.

It uses nothing else of the module, and works in Windows PowerShell 5.1 and PowerShell 7. Dot-sourcing it loads the
functions and runs nothing.

.PARAMETER OutputPath
An existing folder for the files.

.PARAMETER Trigger
Why it runs: Failure (a new failure on the device) or End (the end of a collection). It is written into the files.

.PARAMETER Test
The tests to run, with commas between them: network, connectivity, delivery-optimization.
#>
[Diagnostics.CodeAnalysis.SuppressMessageAttribute("PSUseShouldProcessForStateChangingFunctions", "")]
[CmdletBinding()]
param(
    [string] $OutputPath,
    [ValidateSet('Failure', 'End')][string] $Trigger = 'End',
    [string] $Test = 'network,connectivity,delivery-optimization'
)

$script:ITVersion = '0.9.0'   # with the collector's version; it is in the user agent and in result.json
$script:ITConfig = @{
    EndpointBudgetSeconds       = 45   # hard limit for one run; endpoints not reached by then are listed as not tested
    EndpointParallel            = 32   # endpoints tested at the same time
    EndpointStepMs              = @{ Dns = 3000; Tcp = 3000; Tls = 5000; Http = 5000; Udp = 3000 }   # time limit of each step
    DeliveryOptimizationSeconds = 60   # the longest one read of the Delivery Optimization cmdlets may take
}
$script:ITFaultLog = New-Object 'System.Collections.Generic.List[string]'   # for result.json, each line once

#region Helpers

function Get-ITNowUtc { [datetime]::UtcNow }

function Format-ITUtc {
    param([datetime] $Value)
    $Value.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture)
}

# A fault on the way (an adapter or a registry value that could not be read) goes into result.json, and the test goes on.
function Set-ITFault { param([string] $Source, [string] $Message) $line = "${Source}: $Message"; if (-not $script:ITFaultLog.Contains($line) -and $script:ITFaultLog.Count -lt 100) { $script:ITFaultLog.Add($line) } }
function Clear-ITFault { param([string] $Source) Write-Verbose "$Source was read." }

function Open-ITRegistryKey {
    param([string] $SubKey)
    $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)
    try { $base.OpenSubKey($SubKey); Clear-ITFault -Source "Opening HKLM\$SubKey" }
    catch { Set-ITFault -Source "Opening HKLM\$SubKey" -Message $_.Exception.Message; $null }
    finally { $base.Dispose() }
}

function Get-ITRegValue {
    # $null if the key is absent, otherwise a list of @{name,type,data}. A value that cannot be read is left out and
    # logged once.
    param([string] $SubKey)
    $key = Open-ITRegistryKey -SubKey $SubKey
    if (-not $key) { return $null }
    try {
        $list = New-Object Collections.Generic.List[object]
        foreach ($name in ($key.GetValueNames() | Sort-Object)) {
            $source = "Reading '$name' in HKLM\$SubKey"
            try {
                $kind = $key.GetValueKind($name)
                $raw = $key.GetValue($name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
                switch ($kind) {
                    'DWord' { $data = [uint32]([BitConverter]::ToUInt32([BitConverter]::GetBytes([int]$raw), 0)) }
                    'QWord' { $data = [uint64]([BitConverter]::ToUInt64([BitConverter]::GetBytes([long]$raw), 0)) }
                    'MultiString' { $data = @($raw) }
                    # Binary, None and Unknown come as byte[], written as hex.
                    default { if ($raw -is [byte[]]) { $data = [BitConverter]::ToString($raw).Replace('-', '').ToLowerInvariant() } else { $data = [string]$raw } }
                }
                $list.Add([ordered]@{ name = $name; type = [string]$kind; data = $data })
                Clear-ITFault -Source $source
            }
            catch { Set-ITFault -Source $source -Message $_.Exception.Message }
        }
        , @($list.ToArray())
    }
    finally { $key.Dispose() }
}

#endregion

#region Network adapters

function Get-ITNetworkInterface {
    # Adapters up with IPv4 or IPv6 bound (PowerShell 7 also shows unbound filter interfaces as up), not loopback, via
    # .NET: no WMI, no traffic. An unreadable one is logged once and left out; unreadable DHCP or link speed is unknown.
    $component = [Net.NetworkInformation.NetworkInterfaceComponent]
    foreach ($ni in @(Get-ITAllNetworkInterface)) {
        $source = "Reading network adapter '$($ni.Name)'"
        try {
            if ($ni.OperationalStatus -ne [Net.NetworkInformation.OperationalStatus]::Up) { continue }
            if ($ni.NetworkInterfaceType -eq [Net.NetworkInformation.NetworkInterfaceType]::Loopback) { continue }
            $hasV4 = $ni.Supports($component::IPv4)
            if (-not ($hasV4 -or $ni.Supports($component::IPv6))) { continue }
            $ip = $ni.GetIPProperties()
            $dhcp = $null
            $speed = [long]-1
            $partial = @()
            # Read through get_ methods: PowerShell turns an error in a property read into $null without a word.
            if ($hasV4) { try { $dhcp = [bool]$ip.GetIPv4Properties().get_IsDhcpEnabled() } catch { $partial += "DHCP: $($_.Exception.Message)" } }
            try { $speed = [long]$ni.get_Speed() } catch { $partial += "link speed: $($_.Exception.Message)" }
            $adapter = [pscustomobject]@{
                Name = $ni.Name; Description = $ni.Description; Type = [string]$ni.NetworkInterfaceType; Status = [string]$ni.OperationalStatus
                Speed = $speed; Mac = $ni.GetPhysicalAddress().GetAddressBytes(); DhcpEnabled = $dhcp; DnsSuffix = $ip.DnsSuffix
                Unicast = @(foreach ($u in $ip.UnicastAddresses) {
                        [pscustomobject]@{ Address = $u.Address; PrefixLength = [int]$u.PrefixLength }
                    })
                Gateways = @(foreach ($g in $ip.GatewayAddresses) { $g.Address })
                DnsServers = @(foreach ($d in $ip.DnsAddresses) { $d })
            }
            if ($partial) { Set-ITFault -Source $source -Message ("written as unknown: " + ($partial -join '; ')) } else { Clear-ITFault -Source $source }
            $adapter
        }
        catch { Set-ITFault -Source $source -Message $_.Exception.Message }
    }
}

function Get-ITAllNetworkInterface { [Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() }

function Format-ITIPAddress {
    # Text without a scope ID: Windows PowerShell adds one (%n) to some IPv6 DNS servers and PowerShell 7 does not.
    param([Net.IPAddress] $Address)
    ([Net.IPAddress]::new($Address.GetAddressBytes())).ToString()
}

function ConvertTo-ITNetworkSnapshot {
    # The adapters as their document (network/<stamp>.json). Sorted ordinally, so two runs are easy to compare whatever
    # order Windows lists things in; DNS servers keep the order the resolver uses them.
    param([object[]] $Interface, [datetime] $Now)
    $ordinal = [StringComparer]::Ordinal
    $adapters = New-Object Collections.Generic.List[object]
    $order = New-Object Collections.Generic.List[string]
    foreach ($ni in @($Interface)) {
        if ($null -eq $ni) { continue }
        $lists = @{}
        foreach ($family in 'InterNetwork', 'InterNetworkV6') {
            $items = @(foreach ($u in @($ni.Unicast)) { if ($null -ne $u -and $null -ne $u.Address -and "$($u.Address.AddressFamily)" -eq $family) { [ordered]@{ address = (Format-ITIPAddress $u.Address); prefixLength = [int]$u.PrefixLength } } })
            $sortBy = @(foreach ($x in $items) { "$($x.address)/$($x.prefixLength)" })
            [Array]::Sort([Array]$sortBy, [Array]$items, [Collections.IComparer]$ordinal)
            $lists[$family] = $items
        }
        $gateways = New-Object 'Collections.Generic.SortedSet[string]' ($ordinal)
        foreach ($g in @($ni.Gateways)) { if ($null -ne $g) { $null = $gateways.Add((Format-ITIPAddress $g)) } }
        $dns = @(foreach ($d in @($ni.DnsServers)) { if ($null -ne $d) { Format-ITIPAddress $d } })
        $mac = $null
        if ($ni.Mac -is [array] -and $ni.Mac.Length -gt 0) { $mac = @(foreach ($b in $ni.Mac) { ([byte]$b).ToString('X2') }) -join '-' }
        $speed = $null
        if ($null -ne $ni.Speed -and [long]$ni.Speed -gt 0) { $speed = [long]$ni.Speed }
        $dhcp = $null
        if ($null -ne $ni.DhcpEnabled) { $dhcp = [bool]$ni.DhcpEnabled }
        $suffix = $null
        if (-not [string]::IsNullOrEmpty([string]$ni.DnsSuffix)) { $suffix = [string]$ni.DnsSuffix }
        $adapters.Add([ordered]@{
                name = [string]$ni.Name; description = [string]$ni.Description; type = [string]$ni.Type; status = [string]$ni.Status
                linkSpeedBps = $speed; macAddress = $mac; dhcpEnabled = $dhcp
                ipv4 = $lists['InterNetwork']; ipv6 = $lists['InterNetworkV6']; gateways = @($gateways); dnsServers = $dns; dnsSuffix = $suffix
            })
        $order.Add((@([string]$ni.Name, [string]$ni.Description, $mac) -join [string][char]31))
    }
    $sorted = $adapters.ToArray()
    [Array]::Sort([Array]$order.ToArray(), [Array]$sorted, [Collections.IComparer]$ordinal)
    [ordered]@{ capturedUtc = (Format-ITUtc $Now); adapters = $sorted }
}

#endregion

#region Endpoint test

# From Microsoft Learn only, retrieved 18 Dec 2026 (docs/MICROSOFT-REFERENCES.md); the letter in column 7 names the page.
# One endpoint per line: service|protocol|port|host|path|pattern|source|purpose|why not tested
# pattern is the documented wildcard that a documented concrete host stands for. A row with a reason is not tested.
# Never add a host that Learn does not document. (Intune's page prints swdc02-mscdn.manage.microsoft<.com; the stray <
# is left out.) IP ranges are not swept: each result records the addresses its name resolved to. A documented host that
# failed in a way no device could cause when the list was checked (the name did not exist, or its server gave a
# certificate for another name) is kept, not tested, with that reason, so it cannot be taken for a fault of the device.
# The three go-*.trouter hosts (added 29 Dec 2026) are from page I as Learn's search returned it that day: its Remote Help
# row named them, one per region, 'rolling out March through June 2026'. The page itself then gave only their wildcard,
# which it asks for in all regions for scripts and Win32 apps. All three resolved and answered HTTPS on that day.
$script:ITEndpointListDate = '2026-12-18'
$script:ITEndpointSource = @{
    I = 'https://learn.microsoft.com/intune/fundamentals/endpoints'
    A = 'https://learn.microsoft.com/autopilot/requirements?tabs=networking'
    E = 'https://learn.microsoft.com/entra/identity/devices/how-to-hybrid-join'
    M = 'https://learn.microsoft.com/windows/client-management/mdm-diagnose-enrollment'
    W = 'https://learn.microsoft.com/windows/deployment/do/delivery-optimization-workflow'
    D = 'https://learn.microsoft.com/windows/deployment/do/delivery-optimization-configure'
    F = 'https://learn.microsoft.com/windows/deployment/do/waas-delivery-optimization-faq'
    P = 'https://learn.microsoft.com/windows/privacy/manage-windows-11-endpoints'
    C = 'https://learn.microsoft.com/windows/client-management/mdm/policy-csp-deliveryoptimization#docachehost'
    # Retrieved 19 Dec 2026: the hosts the collector takes the module's package from.
    G = 'https://learn.microsoft.com/powershell/gallery/getting-started'
    R = 'https://learn.microsoft.com/powershell/gallery/powershellget/supported-repositories'
}
$script:ITEndpointText = @'
Intune|https|443|manage.microsoft.com|/||I|Intune service|
Intune|https|443|EnterpriseEnrollment.manage.microsoft.com|/||I|MDM enrollment|
Intune|https|443|enrollment.manage.microsoft.com|/enrollmentserver/discovery.svc|*.manage.microsoft.com|M|MDM enrollment discovery|
Intune|https|443|||*.dm.microsoft.com|I|Intune service|Learn documents no host under this wildcard.
Intune|https|443|swda01-mscdn.manage.microsoft.com|/||I|Win32 app content|
Intune|https|443|swda02-mscdn.manage.microsoft.com|/||I|Win32 app content|
Intune|https|443|swdb01-mscdn.manage.microsoft.com|/||I|Win32 app content|
Intune|https|443|swdb02-mscdn.manage.microsoft.com|/||I|Win32 app content|
Intune|https|443|swdc01-mscdn.manage.microsoft.com|/||I|Win32 app content|
Intune|https|443|swdc02-mscdn.manage.microsoft.com|/||I|Win32 app content|
Intune|https|443|swdd01-mscdn.manage.microsoft.com|/||I|Win32 app content|
Intune|https|443|swdd02-mscdn.manage.microsoft.com|/||I|Win32 app content|
Intune|https|443|swdin01-mscdn.manage.microsoft.com|/||I|Win32 app content|
Intune|https|443|swdin02-mscdn.manage.microsoft.com|/||I|Win32 app content|
Intune|https|443|mmcswdc01.blob.core.windows.net|/||I|Win32 app content|
Intune|https|443|mmcswdc02.blob.core.windows.net|/||I|Win32 app content|
Intune|https|443|aam-content-cdn.manage.microsoft.com|/||I|Enterprise App Catalog app content|
Intune|https|443|imeswda-afd-primary.manage.microsoft.com|/||I|Scripts and Win32 apps, North America|
Intune|https|443|imeswda-afd-secondary.manage.microsoft.com|/||I|Scripts and Win32 apps, North America|
Intune|https|443|imeswda-afd-hotfix.manage.microsoft.com|/||I|Scripts and Win32 apps, North America|
Intune|https|443|imeswdb-afd-primary.manage.microsoft.com|/||I|Scripts and Win32 apps, Europe|
Intune|https|443|imeswdb-afd-secondary.manage.microsoft.com|/||I|Scripts and Win32 apps, Europe|
Intune|https|443|imeswdb-afd-hotfix.manage.microsoft.com|/||I|Scripts and Win32 apps, Europe|
Intune|https|443|imeswdc-afd-primary.manage.microsoft.com|/||I|Scripts and Win32 apps, Asia Pacific|
Intune|https|443|imeswdc-afd-secondary.manage.microsoft.com|/||I|Scripts and Win32 apps, Asia Pacific|
Intune|https|443|imeswdc-afd-hotfix.manage.microsoft.com|/||I|Scripts and Win32 apps, Asia Pacific|
Intune|https|443|go-amer.trouter.communications.svc.cloud.microsoft|/|*.trouter.communications.svc.cloud.microsoft|I|Push connection of the Intune agent (IC3) and Remote Help, Americas and rest of world|
Intune|https|443|go-eu.trouter.communications.svc.cloud.microsoft|/|*.trouter.communications.svc.cloud.microsoft|I|Push connection of the Intune agent (IC3) and Remote Help, Europe|
Intune|https|443|go-apac.trouter.communications.svc.cloud.microsoft|/|*.trouter.communications.svc.cloud.microsoft|I|Push connection of the Intune agent (IC3) and Remote Help, Asia Pacific|
Intune|https|443|intunemaape1.eus.attest.azure.net|/||I|Device health attestation (Windows 11), North America|
Intune|https|443|intunemaape2.eus2.attest.azure.net|/||I|Device health attestation (Windows 11), North America|
Intune|https|443|intunemaape3.cus.attest.azure.net|/||I|Device health attestation (Windows 11), North America|
Intune|https|443|intunemaape4.wus.attest.azure.net|/||I|Device health attestation (Windows 11), North America|
Intune|https|443|intunemaape5.scus.attest.azure.net|/||I|Device health attestation (Windows 11), North America|
Intune|https|443|intunemaape6.ncus.attest.azure.net|/||I|Device health attestation (Windows 11), North America|
Intune|https|443|intunemaape7.neu.attest.azure.net|/||I|Device health attestation (Windows 11), Europe|
Intune|https|443|intunemaape8.neu.attest.azure.net|/||I|Device health attestation (Windows 11), Europe|
Intune|https|443|intunemaape9.neu.attest.azure.net|/||I|Device health attestation (Windows 11), Europe|
Intune|https|443|intunemaape10.weu.attest.azure.net|/||I|Device health attestation (Windows 11), Europe|
Intune|https|443|intunemaape11.weu.attest.azure.net|/||I|Device health attestation (Windows 11), Europe|
Intune|https|443|intunemaape12.weu.attest.azure.net|/||I|Device health attestation (Windows 11), Europe|
Intune|https|443|intunemaape13.jpe.attest.azure.net|/||I|Device health attestation (Windows 11), Asia Pacific|
Intune|https|443|intunemaape17.jpe.attest.azure.net|/||I|Device health attestation (Windows 11), Asia Pacific|
Intune|https|443|intunemaape18.jpe.attest.azure.net|/||I|Device health attestation (Windows 11), Asia Pacific|
Intune|https|443|intunemaape19.jpe.attest.azure.net|/||I|Device health attestation (Windows 11), Asia Pacific|
Intune|https|443|has.spserv.microsoft.com|/||I|Device health attestation (Windows 10)|
Intune|https|443|account.live.com|/||I|Microsoft account|
Intune|https|443|go.microsoft.com|/||I|Endpoint discovery|
Intune|https|443|config.edge.skype.com|/||I|Feature deployment|
Intune|https|443|ecs.office.com|/||I|Feature deployment|
Intune|https|443|fd.api.orgmsg.microsoft.com|/||I|Organizational messages|
Intune|https|443|ris.prod.api.personalization.ideas.microsoft.com|/||I|Organizational messages|
Intune|https|443|config.office.com|/||I|Office customization|
Intune|https|443|||*.officeconfig.msocdn.com|I|Office customization|Learn documents no host under this wildcard.
PushNotifications|https|443|sin.notify.windows.com|/|*.notify.windows.com|I|Windows push notifications|
PushNotifications|https|443|sinwns1011421.wns.windows.com|/|*.wns.windows.com|I|Windows push notifications|Documented, but the name did not resolve when the list was checked (18 Dec 2026), so a failure would not show a device problem.
PushNotifications|https|443|clientconfig.passport.net|/||I|Push notification dependency|
PushNotifications|https|443|windowsphone.com|/||I|Push notification dependency|Its HTTPS server gave a certificate for another name when the list was checked (18 Dec 2026), so the TLS step would fail on every device.
PushNotifications|https|443|c.s-microsoft.com|/|*.s-microsoft.com|I|Push notification dependency|
Entra|https|443|login.microsoftonline.com|/||I|Sign-in and join|
Entra|https|443|graph.windows.net|/||I|Microsoft Entra ID|
Entra|https|443|enterpriseregistration.windows.net|/||E|Device registration|
Entra|https|443|certauth.enterpriseregistration.windows.net|/||I|Device registration|
Entra|https|443|device.login.microsoftonline.com|/||E|Device authentication|
Entra|https|443|autologon.microsoftazuread-sso.com|/||E|Seamless single sign-on, where used|
Autopilot|https|443|ztd.dds.microsoft.com|/||A|Autopilot deployment service|
Autopilot|https|443|login.live.com|/||A|Autopilot deployment service|
Autopilot|https|443|lgmsapeweu.blob.core.windows.net|/||A|Autopilot diagnostics upload|Documented, but the name did not resolve when the list was checked (18 Dec 2026), so a failure would not show a device problem.
Autopilot|https|443|amsua0101lmsas.blob.core.windows.net|/||I|Autopilot diagnostics upload|
Autopilot|https|443|amsua0102lmsas.blob.core.windows.net|/||I|Autopilot diagnostics upload|
Autopilot|https|443|amsua0201lmsas.blob.core.windows.net|/||I|Autopilot diagnostics upload|
Autopilot|https|443|amsua0202lmsas.blob.core.windows.net|/||I|Autopilot diagnostics upload|
Autopilot|https|443|amsua0401lmsas.blob.core.windows.net|/||I|Autopilot diagnostics upload|
Autopilot|https|443|amsua0402lmsas.blob.core.windows.net|/||I|Autopilot diagnostics upload|
Autopilot|https|443|amsua0501lmsas.blob.core.windows.net|/||I|Autopilot diagnostics upload|
Autopilot|https|443|amsua0502lmsas.blob.core.windows.net|/||I|Autopilot diagnostics upload|
Autopilot|https|443|amsua0601lmsas.blob.core.windows.net|/||I|Autopilot diagnostics upload|
Autopilot|https|443|amsua0602lmsas.blob.core.windows.net|/||I|Autopilot diagnostics upload|
Autopilot|https|443|amsua0701lmsas.blob.core.windows.net|/||I|Autopilot diagnostics upload|
Autopilot|https|443|amsua0702lmsas.blob.core.windows.net|/||I|Autopilot diagnostics upload|
Autopilot|https|443|amsua0801lmsas.blob.core.windows.net|/||I|Autopilot diagnostics upload|
Autopilot|https|443|amsua0901lmsas.blob.core.windows.net|/||I|Autopilot diagnostics upload|
Autopilot|https|443|amsua0902lmsas.blob.core.windows.net|/||I|Autopilot diagnostics upload|Documented, but the name did not resolve when the list was checked (18 Dec 2026), so a failure would not show a device problem.
Autopilot|https|443|amsub0101lmsas.blob.core.windows.net|/||I|Autopilot diagnostics upload|
Autopilot|https|443|amsub0102lmsas.blob.core.windows.net|/||I|Autopilot diagnostics upload|
Autopilot|https|443|amsub0201lmsas.blob.core.windows.net|/||I|Autopilot diagnostics upload|
Autopilot|https|443|amsub0202lmsas.blob.core.windows.net|/||I|Autopilot diagnostics upload|
Autopilot|https|443|amsub0301lmsas.blob.core.windows.net|/||I|Autopilot diagnostics upload|
Autopilot|https|443|amsub0302lmsas.blob.core.windows.net|/||I|Autopilot diagnostics upload|
Autopilot|https|443|amsub0501lmsas.blob.core.windows.net|/||I|Autopilot diagnostics upload|
Autopilot|https|443|amsub0502lmsas.blob.core.windows.net|/||I|Autopilot diagnostics upload|
Autopilot|https|443|amsub0601lmsas.blob.core.windows.net|/||I|Autopilot diagnostics upload|
Autopilot|https|443|amsub0701lmsas.blob.core.windows.net|/||I|Autopilot diagnostics upload|
Autopilot|https|443|amsub0801lmsas.blob.core.windows.net|/||I|Autopilot diagnostics upload|Documented, but the name did not resolve when the list was checked (18 Dec 2026), so a failure would not show a device problem.
Autopilot|https|443|amsub0901lmsas.blob.core.windows.net|/||I|Autopilot diagnostics upload|
Autopilot|https|443|amsuc0101lmsas.blob.core.windows.net|/||I|Autopilot diagnostics upload|
Autopilot|https|443|amsuc0201lmsas.blob.core.windows.net|/||I|Autopilot diagnostics upload|
Autopilot|https|443|amsuc0301lmsas.blob.core.windows.net|/||I|Autopilot diagnostics upload|
Autopilot|https|443|amsuc0501lmsas.blob.core.windows.net|/||I|Autopilot diagnostics upload|
Autopilot|https|443|amsuc0601lmsas.blob.core.windows.net|/||I|Autopilot diagnostics upload|
Autopilot|https|443|amsud0101lmsas.blob.core.windows.net|/||I|Autopilot diagnostics upload|
Autopilot|https|443|amsuin01lmsas.blob.core.windows.net|/||I|Autopilot diagnostics upload|
Autopilot|https|443|ekop.intel.com|/ekcertservice||A|TPM attestation (Intel)|
Autopilot|https|443|ekcert.spserv.microsoft.com|/EKCertificate/GetEKCertificate/v1||A|TPM attestation|
Autopilot|https|443|ftpm.amd.com|/pki/aia||A|TPM attestation (AMD)|
Autopilot|https|443|||*.microsoftaik.azure.net|A|TPM attestation|Learn documents no host under this wildcard.
Autopilot|http|80|www.msftconnecttest.com|/|*.msftconnecttest.com|P|Internet connection check (NCSI)|
Autopilot|http|80|ipv6.msftconnecttest.com|/|*.msftconnecttest.com|P|Internet connection check over IPv6 (NCSI)|Not tested: it fails on any network without IPv6, which is not a fault.
WindowsUpdate|http|80|download.windowsupdate.com|/|*.windowsupdate.com|F|Delivery Optimization metadata|
WindowsUpdate|http|80|ctldl.windowsupdate.com|/|*.windowsupdate.com|P|Certificate trust lists|
WindowsUpdate|https|443|tsfe.trafficshaping.dsp.mp.microsoft.com|/||I|Windows Update|
WindowsUpdate|http|80|adl.windows.com|/||I|Windows Update (port 80: on 443 its certificate was for another name when the list was checked)|
WindowsUpdate|https|443|||*.update.microsoft.com|I|Windows Update|Learn documents no host under this wildcard.
DeliveryOptimization|https|443|geo.prod.do.dsp.mp.microsoft.com|/|*.prod.do.dsp.mp.microsoft.com|W|Delivery Optimization service|
DeliveryOptimization|https|443|geover.prod.do.dsp.mp.microsoft.com|/|*.prod.do.dsp.mp.microsoft.com|W|Delivery Optimization service|
DeliveryOptimization|https|443|geo-prod.do.dsp.mp.microsoft.com|/|*.do.dsp.mp.microsoft.com|W|Delivery Optimization service|
DeliveryOptimization|https|443|geover-prod.do.dsp.mp.microsoft.com|/|*.do.dsp.mp.microsoft.com|W|Delivery Optimization service|
DeliveryOptimization|http|80|dl.delivery.mp.microsoft.com|/|*.delivery.mp.microsoft.com|W|Delivery Optimization metadata|
DeliveryOptimization|http|80|||*.dl.delivery.mp.microsoft.com|I|Delivery Optimization content|Learn documents no host under this wildcard.
DeliveryOptimization|tcp|7680||||D|Peer-to-peer|Peers are other devices, not a Microsoft host.
DeliveryOptimization|udp|3544|win1910.ipv6.microsoft.com|||D|Teredo, for peers over the internet|No safe check: an answer needs the Teredo protocol.
Time|udp|123|time.windows.com|||A|Time sync (NTP)|
Store|https|443|displaycatalog.mp.microsoft.com|/||I|Microsoft Store|
Store|https|443|purchase.md.mp.microsoft.com|/||I|Microsoft Store|
Store|https|443|licensing.mp.microsoft.com|/||I|Microsoft Store|
Store|https|443|storeedgefd.dsx.mp.microsoft.com|/||I|Microsoft Store|
Store|https|443|cdn.storeedgefd.dsx.mp.microsoft.com|/||I|Microsoft Store Win32 app fallback cache|
PowerShellGallery|https|443|cdn.powershellgallery.com|/||G|PowerShell Gallery package download|
PowerShellGallery|https|443|www.powershellgallery.com|/api/v2|*.powershellgallery.com|R|PowerShell Gallery feed, PSGallery|
'@

function Limit-ITText {
    # Text cut to Max characters, so no value from a device or a server can make a result file grow without bound.
    param($Text, [int] $Max = 300)
    if ($null -eq $Text) { return $null }
    $s = [string]$Text
    if ($s.Length -gt $Max) { $s = $s.Substring(0, $Max) + '...' }
    $s
}

function Test-ITHostName {
    # True for a DNS name or an IP address.
    param([string] $Name)
    $ip = $null
    if ([Net.IPAddress]::TryParse($Name, [ref]$ip)) { return $true }
    $Name -match '^(?=.{1,253}$)[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$'
}

function New-ITEndpointEntry {
    param([string] $Service, [string] $Protocol, $Port, [string] $HostName, [string] $Path, [string] $Pattern, [string] $Source, [string] $Purpose, [string] $Skip)
    $label = $(if ($HostName) { $HostName } elseif ($Pattern) { $Pattern } else { $Service })
    @{
        Id = ('{0}:{1}/{2}' -f $label, $Port, $Protocol).ToLowerInvariant(); Service = $Service; Protocol = $Protocol; Port = $Port
        Host = $(if ($HostName) { $HostName } else { $null }); Path = $(if ($Path) { $Path } else { '/' }); Pattern = $(if ($Pattern) { $Pattern } else { $null })
        Source = $Source; Purpose = $Purpose; Skip = $(if ($Skip) { $Skip } else { $null })
    }
}

function Get-ITEndpointList {
    # The built-in list as entries. A row that does not fit is kept, not tested, with what was found in it.
    param([string] $Text = $script:ITEndpointText)
    $services = 'Intune', 'Autopilot', 'Entra', 'WindowsUpdate', 'DeliveryOptimization', 'ConnectedCache', 'PushNotifications', 'Time', 'Store', 'PowerShellGallery'
    foreach ($line in ($Text -split "`r?`n")) {
        if (-not $line.Trim() -or $line.TrimStart().StartsWith('#')) { continue }
        $f = @($line.Split('|') | ForEach-Object { $_.Trim() })
        if ($f.Count -ne 9) { New-ITEndpointEntry -Service 'Unknown' -Protocol 'unknown' -HostName $null -Skip ("Unrecognised row in the endpoint list: '{0}'." -f (Limit-ITText $line 200)); continue }
        $port = $f[2] -as [int]
        $why = $f[8]
        if (-not $why) {
            if ($services -notcontains $f[0]) { $why = "Unrecognised service '$($f[0])' in the endpoint list." }
            elseif ('https', 'http', 'tcp', 'udp' -notcontains $f[1]) { $why = "Unrecognised protocol '$($f[1])' in the endpoint list." }
            elseif ($null -eq $port -or $port -lt 1 -or $port -gt 65535) { $why = "Unrecognised port '$($f[2])' in the endpoint list." }
            elseif (-not (Test-ITHostName $f[3])) { $why = "Unrecognised host '$($f[3])' in the endpoint list." }
            elseif ($f[4] -notmatch '^(/[\x21-\x7E]*)?$') { $why = "Unrecognised path '$($f[4])' in the endpoint list." }
            elseif ($f[1] -eq 'udp' -and $port -ne 123) { $why = "No safe check exists for UDP port $port." }
        }
        New-ITEndpointEntry -Service $f[0] -Protocol $f[1].ToLowerInvariant() -Port $(if ($null -ne $port) { $port } else { $f[2] }) -HostName $f[3] -Path $f[4] -Pattern $f[5] -Source $f[6] -Purpose $f[7] -Skip $why
    }
}

function Get-ITCacheHostEntry {
    # Connected Cache servers from DOCacheHost (comma-separated), where Group Policy writes it (documented), then the MDM
    # policy store (not documented). The servers to test, or one entry, not tested, that says why.
    $keys = 'SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization', 'SOFTWARE\Microsoft\PolicyManager\current\device\DeliveryOptimization'
    $notes = New-Object Collections.Generic.List[string]
    $new = { param($name, $why, $where) New-ITEndpointEntry -Service 'ConnectedCache' -Protocol 'http' -Port 80 -HostName $name -Source 'C' -Purpose "Connected Cache server$where" -Skip $why }
    foreach ($key in $keys) {
        # Assigned first: @() would wrap the list Get-ITRegValue returns as one object.
        try { $values = Get-ITRegValue -SubKey $key; $value = @(@($values) | Where-Object { $_ -and $_.name -eq 'DOCacheHost' })[0] }
        catch { $notes.Add("HKLM\$key could not be read: $($_.Exception.Message)"); continue }
        if (-not $value) { continue }
        $where = " (DOCacheHost in HKLM\$key)"
        if ('String', 'ExpandString' -notcontains $value.type) { return (& $new $null ("DOCacheHost is a {0} value, not text, so it was not used. Found: {1}" -f $value.type, (Limit-ITText ([string]$value.data) 100)) $where) }
        $hosts = @(([string]$value.data).Split(',') | ForEach-Object { $_.Trim() } | Where-Object { $_ })
        if (-not $hosts.Count) { return (& $new $null 'DOCacheHost is set but empty.' $where) }
        $list = @(foreach ($h in ($hosts | Select-Object -First 4)) {
                if (Test-ITHostName $h) { & $new $h $null $where } else { & $new $null "Unrecognised cache server entry '$(Limit-ITText $h 100)'." $where }
            })
        if ($hosts.Count -gt 4) { $list += & $new $null "Only the first 4 of $($hosts.Count) cache servers are tested." $where }
        return $list
    }
    $why = 'No cache server is set: DOCacheHost was not found. A cache server given by DHCP option 235 cannot be read.'
    if ($notes.Count) { $why = "$why $($notes -join ' ')" }
    & $new $null $why ''
}

function Get-ITWinHttpProxyText {
    # The machine-wide WinHTTP proxy as netsh shows it to the account running it (SYSTEM in a collection).
    $out = & (Join-Path $env:windir 'System32\netsh.exe') winhttp show proxy 2>&1
    [pscustomobject]@{ Text = (@($out) | ForEach-Object { [string]$_ }) -join "`n"; ExitCode = $LASTEXITCODE }
}

function ConvertTo-ITProxyRoute {
    # A WinHTTP proxy entry ('host:port', or 'http=host:port;https=host:port') and bypass list, or $null if not recognised.
    param([string] $Server, [string] $Bypass)
    $map = @{}
    foreach ($part in $Server.Split(';')) {
        $part = $part.Trim()
        if (-not $part) { continue }
        $scheme = '*'
        if ($part -match '^([A-Za-z]+)=(.+)$') { $scheme = $Matches[1].ToLowerInvariant(); $part = $Matches[2] }
        $part = $part -replace '^[A-Za-z]+://', ''
        if ($part -notmatch '^(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9.-]+)(?::([0-9]{1,5}))?/?$') { return $null }
        $port = $(if ($Matches[2]) { [int]$Matches[2] } else { 80 })
        if ($port -lt 1 -or $port -gt 65535) { return $null }
        $map[$scheme] = @{ Host = $Matches[1].Trim('[', ']'); Port = $port }
    }
    if (-not $map.Count) { return $null }
    # -split, not String.Split: PowerShell 7 picks another Split overload for the same arguments and splits nothing.
    $skip = @(if ($Bypass -and $Bypass -notmatch '^\(none\)$') { $Bypass -split '[;, ]+' | Where-Object { $_ } })
    @{ Map = $map; Bypass = $skip }
}

function Get-ITProxySetting {
    # Record (for the results) and Route. netsh's output is read in English only: other text is Unknown, with what was
    # found, and endpoints are tested directly. WPAD and PAC files are not evaluated.
    $record = [ordered]@{ winHttp = $null; mode = 'Unknown'; error = $null }
    $route = $null
    try {
        $p = Get-ITWinHttpProxyText
        $text = [string]$p.Text
        $record.winHttp = Limit-ITText ((@($text -split "`r?`n" | ForEach-Object { $_.Trim() } | Where-Object { $_ })) -join ' | ') 1000
        if ($p.ExitCode -ne 0) { $record.error = "netsh ended with exit code $($p.ExitCode); endpoints were tested directly." }
        elseif ($text -match '(?m)^\s*Direct access \(no proxy server\)\.?\s*$') { $record.mode = 'Direct' }
        elseif ($text -match '(?m)^\s*Proxy Server\(s\)\s*:\s*(\S+)\s*$') {
            $server = $Matches[1]
            $bypass = $null
            if ($text -match '(?m)^\s*Bypass List\s*:\s*(.*?)\s*$') { $bypass = $Matches[1] }
            $route = ConvertTo-ITProxyRoute -Server $server -Bypass $bypass
            if ($route) { $record.mode = 'Proxy' } else { $record.error = "Unrecognised proxy server entry '$(Limit-ITText $server 200)'; endpoints were tested directly." }
        }
        else { $record.error = 'Unrecognised netsh output (another language, or a changed format); endpoints were tested directly.' }
    }
    catch { $record.error = "netsh could not be run: $($_.Exception.Message); endpoints were tested directly." }
    [pscustomobject]@{ Record = $record; Route = $route }
}

function Get-ITProxyFor {
    # The proxy that WinHTTP would use for this entry, or $null for a direct connection.
    param($Route, $Entry)
    if (-not $Route -or -not $Entry.Host -or 'https', 'http' -notcontains $Entry.Protocol) { return $null }
    foreach ($b in @($Route.Bypass)) {
        if ($b -eq '<local>') { if ($Entry.Host -notmatch '\.') { return $null } }
        elseif ($Entry.Host -like ($b -replace '([\[\]])', '`$1')) { return $null }
    }
    if ($Route.Map.ContainsKey($Entry.Protocol)) { return $Route.Map[$Entry.Protocol] }
    $Route.Map['*']
}

function New-ITCertificateCallback {
    # Stores the certificate bytes, policy errors and chain status in Box and accepts, so a problem is recorded. An
    # expression tree: TLS can call it on a thread where no PowerShell can run.
    param([object[]] $Box)
    $x = [Linq.Expressions.Expression]
    $certType = [Security.Cryptography.X509Certificates.X509Certificate]
    $chainType = [Security.Cryptography.X509Certificates.X509Chain]
    $p = [Linq.Expressions.ParameterExpression[]]@($x::Parameter([object]), $x::Parameter($certType), $x::Parameter($chainType), $x::Parameter([Net.Security.SslPolicyErrors]))
    $target = $x::Constant($Box, [object[]])
    $none = $x::Constant($null, [object])
    $setValue = [Array].GetMethod('SetValue', [type[]]@([object], [int]))
    $set = { param($i, $v) $x::Call($target, $setValue, $v, $x::Constant([int]$i)) }
    $bytes = $x::Condition($x::Equal($p[1], $x::Constant($null, $certType)), $none, $x::Convert($x::Call($p[1], $certType.GetMethod('GetRawCertData', [type[]]@())), [object]))
    $status = $x::Condition($x::Equal($p[2], $x::Constant($null, $chainType)), $none, $x::Convert($x::Property($p[2], 'ChainStatus'), [object]))
    $body = $x::Block([Linq.Expressions.Expression[]]@((& $set 0 $bytes), (& $set 1 $x::Convert($p[3], [object])), (& $set 2 $status), $x::Constant($true)))
    $x::Lambda([Net.Security.RemoteCertificateValidationCallback], $body, $p).Compile()
}

function Get-ITUserAgent { "IntuneTroubleshooter-Collector/$($script:ITVersion)" }

# The most of a proxy's answer to CONNECT that is read while looking for the end of its headers.
$script:ITProxyReplyMaxBytes = 16384

# The network steps. Each starts one step for a probe (one endpoint) and returns its .NET task; the tests replace them.

function Start-ITDnsStep { param($Probe) [Net.Dns]::GetHostAddressesAsync([string]$Probe.Entry.Host) }

function Start-ITTcpStep {
    param($Probe)
    if ($Probe.Proxy) {
        $Probe.Client = New-Object Net.Sockets.TcpClient
        $Probe.Client.SendTimeout = 5000
        return $Probe.Client.ConnectAsync([string]$Probe.Proxy.Host, [int]$Probe.Proxy.Port)
    }
    $Probe.Client = New-Object Net.Sockets.TcpClient($Probe.Address.AddressFamily)
    $Probe.Client.SendTimeout = 5000
    $Probe.Client.ConnectAsync($Probe.Address, [int]$Probe.Entry.Port)
}

function Send-ITText {
    # A request is a few hundred bytes, which the connection's send buffer takes at once.
    param($Probe, [string] $Text)
    $bytes = [Text.Encoding]::ASCII.GetBytes($Text)
    $Probe.Stream.Write($bytes, 0, $bytes.Length)
    $Probe.Stream.Flush()
}

function Start-ITReadStep { param($Probe) $Probe.Stream.ReadAsync($Probe.Buffer, $Probe.Received, $Probe.Buffer.Length - $Probe.Received) }

function Get-ITRequestText {
    # The only text sent: a CONNECT for a proxy tunnel, or one GET without credentials, cookies or device data.
    param($Probe, [switch] $Connect)
    $e = $Probe.Entry
    $name = [string]$e.Host
    $ip = $null
    if ([Net.IPAddress]::TryParse($name, [ref]$ip) -and $ip.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetworkV6) { $name = "[$name]" }
    if ($Connect) { return "CONNECT ${name}:$($e.Port) HTTP/1.1`r`nHost: ${name}:$($e.Port)`r`nUser-Agent: $(Get-ITUserAgent)`r`n`r`n" }
    if (($e.Protocol -eq 'https' -and $e.Port -ne 443) -or ($e.Protocol -eq 'http' -and $e.Port -ne 80)) { $name = '{0}:{1}' -f $name, $e.Port }
    $target = $e.Path
    if ($Probe.Proxy -and $e.Protocol -eq 'http') { $target = "http://$name$($e.Path)" }
    "GET $target HTTP/1.1`r`nHost: $name`r`nUser-Agent: $(Get-ITUserAgent)`r`nAccept: */*`r`nConnection: close`r`n`r`n"
}

function Get-ITSntpRequest {
    # An SNTP client request: version 4, mode 3 (client), every other field zero, so not even the clock is sent.
    $request = New-Object byte[] 48
    $request[0] = 0x23
    , $request
}

function Start-ITProxyConnectStep {
    param($Probe)
    $Probe.Stream = $Probe.Client.GetStream()
    Send-ITText -Probe $Probe -Text (Get-ITRequestText -Probe $Probe -Connect)
    Start-ITReadStep -Probe $Probe
}

function Start-ITTlsStep {
    param($Probe)
    if (-not $Probe.Stream) { $Probe.Stream = $Probe.Client.GetStream() }
    $Probe.Box = New-Object object[] 3
    $Probe.Ssl = New-Object Net.Security.SslStream($Probe.Stream, $false, (New-ITCertificateCallback -Box $Probe.Box))
    $Probe.Stream = $Probe.Ssl
    # None lets Windows choose (.NET 4.7 and later), else TLS 1.2. Revocation is not checked.
    try { $Probe.Ssl.AuthenticateAsClientAsync([string]$Probe.Entry.Host, $null, [Security.Authentication.SslProtocols]::None, $false) }
    catch { $Probe.Ssl.AuthenticateAsClientAsync([string]$Probe.Entry.Host, $null, [Security.Authentication.SslProtocols]3072, $false) }
}

function Start-ITHttpStep {
    param($Probe)
    if (-not $Probe.Stream) { $Probe.Stream = $Probe.Client.GetStream() }
    Send-ITText -Probe $Probe -Text (Get-ITRequestText -Probe $Probe)
    Start-ITReadStep -Probe $Probe
}

function Start-ITUdpStep {
    param($Probe)
    $Probe.Udp = New-Object Net.Sockets.UdpClient($Probe.Address.AddressFamily)
    $Probe.Udp.Connect($Probe.Address, [int]$Probe.Entry.Port)
    $request = Get-ITSntpRequest
    $null = $Probe.Udp.Send($request, $request.Length)
    $Probe.Udp.ReceiveAsync()
}

function Get-ITTcpAddress {
    # The address connected to (looked up, or the proxy's), through get_ methods, which throw instead of giving $null.
    param($Probe)
    if (-not $Probe.Proxy) { return (Format-ITIPAddress $Probe.Address) }
    Format-ITIPAddress $Probe.Client.get_Client().get_RemoteEndPoint().get_Address()
}

function Get-ITTlsInfo {
    # What the TLS step saw: protocol, certificate subject, issuer and expiry, policy errors and chain status (Box).
    # Read through get_ methods, so a certificate that cannot be read says so.
    param($Probe)
    $info = [pscustomobject]@{ Protocol = [string]$Probe.Ssl.get_SslProtocol(); Certificate = $null; Errors = $Probe.Box[1]; Chain = $Probe.Box[2]; CertificateError = $null }
    if ($Probe.Box[0]) {
        try {
            $c = New-Object Security.Cryptography.X509Certificates.X509Certificate2(, [byte[]]$Probe.Box[0])
            try { $info.Certificate = [pscustomobject]@{ Subject = $c.get_Subject(); Issuer = $c.get_Issuer(); NotAfter = $c.get_NotAfter() } }
            finally { $c.Dispose() }
        }
        catch { $info.CertificateError = "the certificate could not be read: $($_.Exception.Message)" }
    }
    $info
}

function ConvertTo-ITPolicyError {
    # The names of the policy errors and, when the chain is in error, of its problems. An unnamed value stays a number.
    param($Errors, $Chain)
    $names = New-Object Collections.Generic.List[string]
    $add = { param($text, $ok) foreach ($n in ([string]$text).Split(',')) { $n = $n.Trim(); if ($n -and $n -ne $ok -and -not $names.Contains($n)) { $names.Add($n) } } }
    & $add $Errors 'None'
    if (([long]($Errors -as [long])) -band 4) { foreach ($s in @($Chain)) { if ($null -ne $s) { & $add $s.Status 'NoError' } } }
    $names.ToArray()
}

function New-ITStepRecord {
    param([string] $Step, [string] $Message, [long] $Ms = 0)
    switch ($Step) {
        'Dns' { [ordered]@{ ok = $false; addresses = @(); ms = $Ms; error = $Message } }
        'Tcp' { [ordered]@{ ok = $false; address = $null; viaProxy = $null; ms = $Ms; error = $Message } }
        'Tls' { [ordered]@{ ok = $false; protocol = $null; subject = $null; issuer = $null; notAfter = $null; policyErrors = @(); ms = $Ms; error = $Message } }
        'Http' { [ordered]@{ ok = $false; status = $null; ms = $Ms; error = $Message } }
        'Udp' { [ordered]@{ ok = $false; address = $null; ms = $Ms; error = $Message } }
    }
}

function New-ITEndpointResult {
    param($Entry)
    $r = [ordered]@{
        id = $Entry.Id; service = $Entry.Service; purpose = $Entry.Purpose; host = $Entry.Host; port = $Entry.Port; protocol = $Entry.Protocol
        pattern = $Entry.Pattern; outcome = 'NotTested'; failedStep = $null; reason = $Entry.Skip; dns = $null; tcp = $null; tls = $null; http = $null
    }
    if ($Entry.Protocol -eq 'udp') { $r.udp = $null }
    $r
}

function Get-ITStepName { param([string] $Stage) if ($Stage -eq 'Connect') { 'Tcp' } else { $Stage } }

function Set-ITProbeFailed {
    # Ends the endpoint as Failed at its current step (a record is made if it had none). After a certificate problem,
    # the TLS step stays the one that failed.
    param($Probe, [string] $Message)
    $r = $Probe.Result
    $step = Get-ITStepName $Probe.Stage
    $key = $step.ToLowerInvariant()
    if ($null -eq $r[$key]) { $r[$key] = New-ITStepRecord -Step $step -Message $Message -Ms $Probe.Watch.ElapsedMilliseconds }
    elseif ($Message) { $r[$key].ok = $false; $r[$key].error = $Message }
    $r.outcome = 'Failed'; $r.failedStep = $step; $r.reason = $r[$key].error
    if ($Probe.TlsProblem -and $step -eq 'Http') { $r.failedStep = 'Tls'; $r.reason = "$($Probe.TlsProblem); then HTTP: $($r[$key].error)" }
}

function Set-ITProbeDone {
    param($Probe)
    $r = $Probe.Result
    if ($Probe.TlsProblem) { $r.outcome = 'Failed'; $r.failedStep = 'Tls'; $r.reason = $Probe.TlsProblem }
    else { $r.outcome = 'Success'; $r.failedStep = $null; $r.reason = $null }
}

function Start-ITProbeStage {
    param($Probe, [string] $Stage)
    $Probe.Stage = $Stage
    $Probe.Limit = [int]$script:ITConfig.EndpointStepMs[$(if ($Stage -eq 'Connect') { 'Http' } else { $Stage })]
    if ($Probe.Limit -le 0) { $Probe.Limit = 3000 }
    # A reply is read to its first line (1 KB at most); a proxy's answer to CONNECT to the end of its headers (16 KB).
    if ('Connect', 'Http' -contains $Stage) {
        $Probe.Buffer = New-Object byte[] $(if ($Stage -eq 'Connect') { $script:ITProxyReplyMaxBytes } else { 1024 })
        $Probe.Received = 0; $Probe.ReadError = $null; $Probe.HeadersEnd = $false
    }
    $Probe.Watch.Restart()
    $task = switch ($Stage) {
        'Dns' { Start-ITDnsStep -Probe $Probe }
        'Tcp' { Start-ITTcpStep -Probe $Probe }
        'Connect' { Start-ITProxyConnectStep -Probe $Probe }
        'Tls' { Start-ITTlsStep -Probe $Probe }
        'Http' { Start-ITHttpStep -Probe $Probe }
        'Udp' { Start-ITUdpStep -Probe $Probe }
    }
    if ($task -isnot [Threading.Tasks.Task]) { throw "The $Stage step did not start." }
    $Probe.Task = $task
}

function Read-ITReplyMore {
    # Adds Count bytes to the reply. $true when another read has started: the part needed is not in yet, the server has
    # not closed, there is room and time. Only the new bytes and the three before them are searched.
    param($Probe, [int] $Count)
    if ($Count -le 0) { return $false }
    $from = [Math]::Max(0, $Probe.Received - 3)
    $Probe.Received = [Math]::Min($Probe.Buffer.Length, $Probe.Received + $Count)
    $text = [Text.Encoding]::ASCII.GetString($Probe.Buffer, $from, $Probe.Received - $from)
    if ($Probe.Stage -eq 'Connect') {
        # A blank line ends the headers (a bare line feed is accepted, as HTTP allows).
        if ($text -match "\r?\n\r?\n") { $Probe.HeadersEnd = $true; return $false }
    }
    elseif ($text.Contains("`n")) { return $false }
    if ($Probe.Received -ge $Probe.Buffer.Length) { return $false }
    # A trickle finishes each read at once, so the step's limit is checked here too.
    if ($Probe.Watch.ElapsedMilliseconds -ge $Probe.Limit) { $Probe.ReadError = 'No answer within {0} ms.' -f $Probe.Limit; return $false }
    try { $Probe.Task = Start-ITReadStep -Probe $Probe; return $true }
    catch { $Probe.ReadError = Limit-ITText $_.Exception.Message; return $false }
}

function Get-ITReplyLine {
    # The first line of the reply, with anything not printable replaced, for the result.
    param($Probe)
    if (-not $Probe.Buffer -or $Probe.Received -le 0) { return '' }
    $text = [Text.Encoding]::ASCII.GetString($Probe.Buffer, 0, [Math]::Min($Probe.Received, $Probe.Buffer.Length))
    Limit-ITText ((($text -split "`r?`n")[0]) -replace '[^\x20-\x7E]', '?') 120
}

function Complete-ITProbeStage {
    # Handles the end of the current step: its task finished, or Failure says why it did not.
    param($Probe, [string] $Failure)
    $r = $Probe.Result; $e = $Probe.Entry; $t = $Probe.Task
    $Probe.Task = $null
    $ms = [long]$Probe.Watch.ElapsedMilliseconds
    $err = $Failure
    if (-not $err -and $t.IsFaulted) { $err = Limit-ITText $t.Exception.GetBaseException().Message }
    elseif (-not $err -and $t.IsCanceled) { $err = 'The step was cancelled.' }
    switch ($Probe.Stage) {
        'Dns' {
            $list = @()
            if (-not $err) { $list = @(@($t.Result) | Where-Object { $_ -is [Net.IPAddress] }); if (-not $list.Count) { $err = 'No address was returned.' } }
            $rec = New-ITStepRecord -Step 'Dns' -Message $err -Ms $ms
            $rec.ok = -not $err
            $rec.addresses = @($list | Select-Object -First 8 | ForEach-Object { Format-ITIPAddress $_ })
            $r.dns = $rec
            # Through a proxy, the proxy looks the name up, so a local failure does not end the test.
            if ($err -and -not $Probe.Proxy) { return (Set-ITProbeFailed -Probe $Probe) }
            if ($list.Count) { $Probe.Address = $list[0] }
            if ($e.Protocol -eq 'udp') { return (Step-ITProbe -Probe $Probe -Stage 'Udp') }
            return (Step-ITProbe -Probe $Probe -Stage 'Tcp')
        }
        'Tcp' {
            $rec = New-ITStepRecord -Step 'Tcp' -Message $err -Ms $ms
            $rec.ok = -not $err
            if ($Probe.Proxy) { $rec.viaProxy = '{0}:{1}' -f $Probe.Proxy.Host, $Probe.Proxy.Port }
            $r.tcp = $rec
            if ($err) { return (Set-ITProbeFailed -Probe $Probe) }
            # Still a connection when its address cannot be read.
            try { $rec.address = Get-ITTcpAddress -Probe $Probe }
            catch { $rec.error = Limit-ITText "Connected, but the address could not be read: $($_.Exception.Message)" }
            if ($e.Protocol -eq 'tcp') { return (Set-ITProbeDone -Probe $Probe) }
            if ($e.Protocol -eq 'http') { return (Step-ITProbe -Probe $Probe -Stage 'Http') }
            if ($Probe.Proxy) { return (Step-ITProbe -Probe $Probe -Stage 'Connect') }
            return (Step-ITProbe -Probe $Probe -Stage 'Tls')
        }
        'Tls' {
            $rec = New-ITStepRecord -Step 'Tls' -Message $err -Ms $ms
            $r.tls = $rec
            if ($err) { return (Set-ITProbeFailed -Probe $Probe) }
            $info = Get-ITTlsInfo -Probe $Probe
            $cert = $info.Certificate
            $problems = @(ConvertTo-ITPolicyError -Errors $info.Errors -Chain $info.Chain)
            $why = $null
            if ($info.CertificateError) { $why = $info.CertificateError }
            elseif ($null -eq $info.Errors) { $why = 'The certificate check did not run, so the certificate is not counted as valid.' }
            elseif ($problems.Count) { $why = 'Certificate not accepted: ' + ($problems -join ', ') }
            $rec.ok = -not $why; $rec.error = $why; $rec.protocol = Limit-ITText $info.Protocol 40; $rec.policyErrors = $problems
            if ($cert) { $rec.subject = Limit-ITText $cert.Subject; $rec.issuer = Limit-ITText $cert.Issuer; $rec.notAfter = Format-ITUtc $cert.NotAfter }
            # A certificate problem is recorded, and the request is still made: an answer shows the host was reached.
            if ($why) { $Probe.TlsProblem = $why }
            return (Step-ITProbe -Probe $Probe -Stage 'Http')
        }
        { 'Connect', 'Http' -contains $_ } {
            if (-not $err -and (Read-ITReplyMore -Probe $Probe -Count ([int]$t.Result))) { return }
            if (-not $err) { $err = $Probe.ReadError }
            $line = Get-ITReplyLine -Probe $Probe
            $status = $null
            if ($line -match '^HTTP/\d\.\d (\d{3})(\s|$)') { $status = [int]$Matches[1] }
            $why = $null
            if ($null -ne $status -and ($status -lt 100 -or $status -gt 599)) { $why = "Unrecognised HTTP status $status." }
            elseif ($null -eq $status -and $line) { $why = "Unrecognised reply: '$line'." + $(if ($err) { " Then: $err" }) }
            elseif ($null -eq $status -and $err) { $why = $err }
            elseif ($null -eq $status) { $why = 'The connection was closed without a reply.' }
            if ($Probe.Stage -eq 'Connect') {
                $r.tcp.ms = [long]$r.tcp.ms + $ms
                if (-not $why -and $status -ge 200 -and $status -le 299) {
                    # Unread header bytes would reach the handshake and be blamed on the endpoint, so an answer that did
                    # not end fails here, at Tcp.
                    if ($Probe.HeadersEnd) { $Probe.Buffer = $null; return (Step-ITProbe -Probe $Probe -Stage 'Tls') }
                    $rest = $(if ($err) { "its answer did not end, so TLS was not tried: $err" }
                        elseif ($Probe.Received -ge $Probe.Buffer.Length) { "its headers did not end within $($Probe.Buffer.Length) bytes, so TLS was not tried." }
                        else { 'it closed the connection before its headers ended, so TLS was not tried.' })
                    return (Set-ITProbeFailed -Probe $Probe -Message (Limit-ITText "The proxy accepted the tunnel with '$line', but $rest"))
                }
                if (-not $why) { $why = "The proxy refused the tunnel: '$line'." }
                return (Set-ITProbeFailed -Probe $Probe -Message $why)
            }
            # Plain HTTP through a proxy: the answer may be the proxy's own. 407 and 502 to 504 fail the step; a 403 counts,
            # with a note that the proxy may have blocked it.
            $note = $null
            if (-not $why -and $Probe.Proxy -and $e.Protocol -eq 'http') {
                if ($status -eq 407) { $why = 'The proxy asked for authentication (HTTP 407); the endpoint was not reached.' }
                elseif ($status -ge 502 -and $status -le 504) { $why = "Through the proxy, HTTP ${status}: the proxy could not reach the endpoint, or a gateway or the endpoint was unavailable. The endpoint was not shown to be reached." }
                elseif ($status -eq 403) { $note = 'Through the proxy, HTTP 403 can be the proxy blocking this endpoint rather than the endpoint''s own answer; the result does not show which.' }
            }
            $rec = New-ITStepRecord -Step 'Http' -Message $why -Ms $ms
            $rec.ok = -not $why; $rec.status = $status
            if ($note) { $rec.error = $note }
            $r.http = $rec
            if ($why) { return (Set-ITProbeFailed -Probe $Probe) }
            return (Set-ITProbeDone -Probe $Probe)
        }
        'Udp' {
            $rec = New-ITStepRecord -Step 'Udp' -Message $err -Ms $ms
            if ($Probe.Address) { $rec.address = Format-ITIPAddress $Probe.Address }
            if (-not $err) {
                $bytes = $t.Result.Buffer
                if ($null -eq $bytes) { $bytes = [byte[]]@() }
                # A server reply: mode 4 and a version from 1 to 4.
                if ($bytes.Length -ge 48 -and ($bytes[0] -band 7) -eq 4 -and (($bytes[0] -shr 3) -band 7) -ge 1 -and (($bytes[0] -shr 3) -band 7) -le 4) { $rec.ok = $true }
                else { $rec.error = 'Unrecognised reply: {0} bytes, first byte 0x{1:X2}.' -f $bytes.Length, $(if ($bytes.Length) { $bytes[0] } else { 0 }) }
            }
            $r.udp = $rec
            if (-not $rec.ok) { return (Set-ITProbeFailed -Probe $Probe) }
            return (Set-ITProbeDone -Probe $Probe)
        }
    }
}

function Step-ITProbe {
    # With Stage, starts that step; without, handles the end of the current one. Never throws: a step that cannot start
    # fails the endpoint there; a fault in handling a result leaves it not tested, with the reason.
    param($Probe, [string] $Stage, [string] $Failure)
    if ($Stage) {
        try { Start-ITProbeStage -Probe $Probe -Stage $Stage }
        catch { $Probe.Task = $null; Set-ITProbeFailed -Probe $Probe -Message (Limit-ITText $_.Exception.Message) }
        return
    }
    try { Complete-ITProbeStage -Probe $Probe -Failure $Failure }
    catch {
        $Probe.Task = $null
        $r = $Probe.Result
        $r.outcome = 'NotTested'; $r.failedStep = $null; $r.reason = Limit-ITText "The test itself failed in the $(Get-ITStepName $Probe.Stage) step: $($_.Exception.Message)"
    }
}

function Close-ITProbe {
    # Closing also ends a step still waiting on the connection.
    param($Probe)
    foreach ($name in 'Ssl', 'Client', 'Udp') {
        if ($Probe[$name]) {
            # Expected, and nothing is lost: closing a connection the other side already dropped can throw. The endpoint's
            # result is recorded before this, and the next object (the socket under a TLS stream) is still closed.
            try { $Probe[$name].Dispose() } catch { Write-Verbose "Closing a test connection: $($_.Exception.Message)" }
            $Probe[$name] = $null
        }
    }
}

function Invoke-ITEndpointTest {
    # Tests each entry: name lookup, connection, TLS, then one unauthenticated request (or SNTP). .NET tasks run in the
    # background; this thread moves each endpoint on. Steps have time limits, the run a hard budget. Results in entry order.
    param([object[]] $Entry, $Route)
    $cfg = $script:ITConfig
    $budgetMs = [long]$cfg.EndpointBudgetSeconds * 1000
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $queue = New-Object Collections.Generic.Queue[object]
    $results = @(foreach ($e in @($Entry)) {
            $r = New-ITEndpointResult $e
            if (-not $e.Skip) { $queue.Enqueue(@{ Entry = $e; Result = $r; Proxy = (Get-ITProxyFor -Route $Route -Entry $e); Watch = (New-Object Diagnostics.Stopwatch) }) }
            $r
        })
    $active = New-Object Collections.Generic.List[object]
    try {
        while ($queue.Count -or $active.Count) {
            $left = $budgetMs - $clock.ElapsedMilliseconds
            if ($left -le 0) { break }
            while ($queue.Count -and $active.Count -lt [Math]::Max(1, [int]$cfg.EndpointParallel)) {
                $p = $queue.Dequeue()
                Step-ITProbe -Probe $p -Stage 'Dns'
                if ($p.Task) { $active.Add($p) } else { Close-ITProbe $p }
            }
            if (-not $active.Count) { continue }
            $null = [Threading.Tasks.Task]::WaitAny([Threading.Tasks.Task[]]@(foreach ($p in $active) { $p.Task }), [int][Math]::Min(250, [Math]::Max(1, $left)))
            # ToArray: @() fails on a List[object] made by New-Object.
            foreach ($p in $active.ToArray()) {
                if ($p.Task.IsCompleted) { Step-ITProbe -Probe $p }
                elseif ($p.Watch.ElapsedMilliseconds -ge $p.Limit) { Step-ITProbe -Probe $p -Failure ('No answer within {0} ms.' -f $p.Limit) }
                if (-not $p.Task) { $null = $active.Remove($p); Close-ITProbe $p }
            }
        }
    }
    finally {
        $why = "The run's time budget ($($cfg.EndpointBudgetSeconds) s) ran out"
        foreach ($p in $active) {
            $p.Result.outcome = 'NotTested'; $p.Result.failedStep = $null; $p.Result.reason = "$why during the $(Get-ITStepName $p.Stage) step."
            Close-ITProbe $p
        }
        foreach ($p in $queue) { $p.Result.reason = "$why before this endpoint was tested." }
    }
    $results
}

function Get-ITConnectivityDocument {
    # One run as its document (connectivity/<stamp>.json): the proxy, then the built-in list plus the Connected Cache
    # servers, their ids made unique.
    param([datetime] $Now, [string] $Trigger)
    $watch = [Diagnostics.Stopwatch]::StartNew()
    $proxy = Get-ITProxySetting
    $entries = @(@(Get-ITEndpointList) + @(Get-ITCacheHostEntry))
    $ids = @{}
    foreach ($e in $entries) { $id = $e.Id; $n = 1; while ($ids.ContainsKey($e.Id)) { $n++; $e.Id = "$id#$n" }; $ids[$e.Id] = $true }
    $results = @(Invoke-ITEndpointTest -Entry $entries -Route $proxy.Route)
    [ordered]@{ capturedUtc = (Format-ITUtc $Now); trigger = $Trigger; listDate = $script:ITEndpointListDate; durationMs = [long]$watch.ElapsedMilliseconds; proxy = $proxy.Record; results = $results }
}

#endregion

#region Delivery Optimization

function Get-ITDeliveryOptimization {
    # What Windows' DeliveryOptimization cmdlets report, read only, as one document: configuration, this month's traffic,
    # the present state, the files in the cache and the errors in the service's log. In a runspace of its own, so one that
    # hangs is left at Seconds, and one after another: several at once made the file list incomplete (21 Dec 2026). Never
    # with -Flush, which stops the service. Of an address only the host is kept.
    param([datetime] $Now, [string] $Trigger, [int] $Seconds = 60)
    $names = 'config', 'month', 'now', 'files', 'log'
    $read = [hashtable]::Synchronized(@{})
    $watch = [Diagnostics.Stopwatch]::StartNew()
    $shell = [PowerShell]::Create().AddScript({
            param($Read, $Names)
            $utc = { param($t) $t.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture) }
            $row = {
                param($Item)
                $r = [ordered]@{}
                foreach ($p in $Item.PSObject.Properties) {
                    $v = $p.Value
                    $r[$p.Name] = $(if ($null -eq $v -or $v -is [bool]) { $v } elseif ($v -is [datetime]) { & $utc $v } elseif ($v -is [timespan]) { $v.TotalSeconds }
                        elseif ($v -is [ValueType] -and $v -isnot [enum]) { $v } else { "$v" -replace '^\w+://([^/?#]*).*$', '$1' })
                }
                $r
            }
            foreach ($name in $Names) {
                $clock = [Diagnostics.Stopwatch]::StartNew()
                $part = [ordered]@{ error = $null; durationMs = 0 }
                try {
                    switch ($name) {
                        'config' { $part.values = & $row (Get-DOConfig -Verbose -ErrorAction Stop) }
                        'month' { $part.values = & $row (Get-DeliveryOptimizationPerfSnapThisMonth -ErrorAction Stop) }
                        'now' { $part.values = & $row (Get-DeliveryOptimizationPerfSnap -ErrorAction Stop) }
                        'files' {
                            $all = @(Get-DeliveryOptimizationStatus -ErrorAction Stop | Sort-Object TotalBytesDownloaded -Descending)
                            $part.total = $all.Count
                            $part.items = @($all | Select-Object -First 200 | ForEach-Object { & $row $_ })
                        }
                        'log' {
                            $seen = @{ n = 0 }; $groups = @{}
                            Get-DeliveryOptimizationLog -ErrorAction Stop | ForEach-Object {
                                $t = $_.TimeCreated
                                $seen.n++
                                if (-not $seen.a -or $t -lt $seen.a) { $seen.a = $t }
                                if (-not $seen.b -or $t -gt $seen.b) { $seen.b = $t }
                                if (1, 2 -notcontains $_.Level) { return }
                                $m = "$($_.Message)"
                                $code = $http = $null   # not $(if ...): with no value 5.1 writes that as {}
                                if ($null -ne $_.ErrorCode) { $code = '0x{0:x8}' -f $_.ErrorCode } elseif ($m -match '(?i)(?:\b0x|\b(?:failed|error|hr)\s*[:=]\s*)(8[0-9a-f]{7})\b') { $code = '0x' + $Matches[1].ToLower() }
                                if ($m -match 'status code: (\d{3})\b') { $http = $Matches[1] }
                                $key = "$code|$http|$($_.Function)"
                                $g = $groups[$key]
                                if (-not $g) { $g = $groups[$key] = @{ code = $code; http = $http; function = "$($_.Function)"; n = 0; a = $t; b = $t; m = '' } }
                                $g.n++
                                if ($t -le $g.a) { $g.a = $t }
                                if ($t -ge $g.b) { $g.b = $t; $g.m = $m }
                            }
                            $part.entries = $seen.n
                            if ($seen.n) { $part.firstUtc = & $utc $seen.a; $part.lastUtc = & $utc $seen.b }
                            $part.total = $groups.Count
                            $part.items = @($groups.Values | Sort-Object { $_.n } -Descending | Select-Object -First 100 | ForEach-Object {
                                    $m = $_.m -replace '(?<=\?)[^\s,]+', '...' -replace '\w:\\[^\s,\]]*\\', ''
                                    [ordered]@{ code = $_.code; http = $_.http; function = $_.function; count = $_.n; firstUtc = (& $utc $_.a); lastUtc = (& $utc $_.b); message = $m.Substring(0, [Math]::Min(300, $m.Length)) }
                                })
                        }
                    }
                }
                catch { $part.error = "$($_.Exception.Message)" }
                $part.durationMs = $clock.ElapsedMilliseconds
                $Read[$name] = $part
            }
        }).AddArgument($read).AddArgument($names)
    $run = $shell.BeginInvoke()
    $failure = "Not read within $Seconds seconds."
    if ($run.AsyncWaitHandle.WaitOne($Seconds * 1000)) {
        try { $null = $shell.EndInvoke($run) } catch { $failure = "$($_.Exception.Message)" }
        $shell.Dispose()
    }
    else { $null = $shell.BeginStop($null, $null) }
    $doc = [ordered]@{ schemaVersion = 1; capturedUtc = (Format-ITUtc $Now); trigger = $Trigger; durationMs = [long]$watch.ElapsedMilliseconds }
    foreach ($name in $names) { $doc[$name] = $(if ($read[$name]) { $read[$name] } else { [ordered]@{ error = $failure; durationMs = $null } }) }
    $doc
}

#endregion

#region Run

function Get-ITDeviceTestResult {
    # The document and a one-line summary of the test Name.
    param([string] $Name, [datetime] $Now, [string] $Trigger)
    switch ($Name) {
        'network' {
            $doc = ConvertTo-ITNetworkSnapshot -Interface @(Get-ITNetworkInterface) -Now $Now
            return @{ Document = $doc; Summary = "$(@($doc.adapters).Count) adapter(s) up" }
        }
        'connectivity' {
            $doc = Get-ITConnectivityDocument -Now $Now -Trigger $Trigger
            $count = { param($o) @($doc.results | Where-Object { $_.outcome -eq $o }).Count }
            return @{ Document = $doc; Summary = '{0} reached, {1} failed, {2} not tested; WinHTTP proxy {3}' -f (& $count 'Success'), (& $count 'Failed'), (& $count 'NotTested'), $doc.proxy.mode }
        }
        'delivery-optimization' {
            $doc = Get-ITDeliveryOptimization -Now $Now -Trigger $Trigger -Seconds $script:ITConfig.DeliveryOptimizationSeconds
            $bad = @('config', 'month', 'now', 'files', 'log' | Where-Object { $doc[$_].error })
            return @{ Document = $doc; Summary = $(if ($bad) { "not read: $($bad -join ', ') ($($doc[$bad[0]].error))" } else { 'all parts read' }) }
        }
    }
    throw "'$(Limit-ITText $Name 40)' is not a test this script knows (network, connectivity, delivery-optimization)"
}

function Invoke-ITDeviceTest {
    # Runs the tests one after the other and writes their files; result.json last, so its presence means the run ended.
    param([string] $OutputPath, [string] $Trigger, [string[]] $Test)
    $utf8 = New-Object Text.UTF8Encoding($false)
    $started = Get-ITNowUtc
    $tests = @(foreach ($name in $Test) {
            $watch = [Diagnostics.Stopwatch]::StartNew()
            $one = [ordered]@{ name = $name; outcome = 'Success'; reason = $null; durationMs = 0 }
            try {
                $r = Get-ITDeviceTestResult -Name $name -Now (Get-ITNowUtc) -Trigger $Trigger
                [IO.File]::WriteAllText((Join-Path $OutputPath "$name.json"), (ConvertTo-Json -InputObject $r.Document -Depth 10), $utf8)
                $one.reason = Limit-ITText $r.Summary 500
            }
            catch { $one.outcome = 'Failed'; $one.reason = Limit-ITText $_.Exception.Message 500 }
            $one.durationMs = [long]$watch.ElapsedMilliseconds
            $one
        })
    $doc = [ordered]@{
        schemaVersion = 1; version = $script:ITVersion; trigger = $Trigger; startedUtc = (Format-ITUtc $started); endedUtc = (Format-ITUtc (Get-ITNowUtc))
        psVersion = [string]$PSVersionTable.PSVersion; tests = $tests; faults = @($script:ITFaultLog | ForEach-Object { Limit-ITText $_ 500 })
    }
    [IO.File]::WriteAllText((Join-Path $OutputPath 'result.json'), (ConvertTo-Json -InputObject $doc -Depth 5), $utf8)
}

#endregion

# Dot-sourcing (as the module and the tests do) loads the functions without running anything.
if ($MyInvocation.InvocationName -ne '.') {
    $ErrorActionPreference = 'Stop'
    try {
        if (-not $OutputPath -or -not (Test-Path -LiteralPath $OutputPath -PathType Container)) { throw "OutputPath '$OutputPath' is not a folder." }
        Invoke-ITDeviceTest -OutputPath $OutputPath -Trigger $Trigger -Test @($Test -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
        exit 0
    }
    catch { Write-Error -Message $_.Exception.Message -ErrorAction Continue; exit 1 }
}
