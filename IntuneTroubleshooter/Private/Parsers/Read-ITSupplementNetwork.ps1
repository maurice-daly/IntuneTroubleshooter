function Read-ITNetworkSnapshot {
    <#
    .SYNOPSIS
        Reads one network snapshot written by the Autopilot collector: the adapters that were up, with their addresses.
    .DESCRIPTION
        A snapshot is network/<yyyyMMddTHHmmssZ>.json: {capturedUtc, adapters:[{name, description, type, status,
        linkSpeedBps, macAddress, dhcpEnabled, ipv4:[{address, prefixLength}], ipv6:[...], gateways:[], dnsServers:[],
        dnsSuffix}]} (docs/COLLECTOR.md, Network adapters).

        Each adapter becomes an IntuneTroubleshooter.NetworkAdapter with the same fields. Values are kept as found, but
        anything that is not as the collector writes it is listed in the adapter's Unrecognised and, counted, in
        Warnings, and never taken as normal: a status other than Up, a type that is neither a NetworkInterfaceType name
        nor a number, a missing field, a field of the wrong kind (which then reads as empty), and list items that are not
        an address object or text (left out). An adapter that is not an object counts as Malformed. Fields the module
        does not know are ignored. A missing or unreadable capturedUtc falls back to the file name, with a warning.

        Adapters are read without a function call per adapter, as DEVELOPING.md asks of a loop per record.
        This function must not use module state: it also runs in parallel runspaces.
    .OUTPUTS
        IntuneTroubleshooter.NetworkSnapshot: Path, CapturedUtc, Adapters, Malformed, Warnings, Error.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseLiteralInitializerForHashtable', '', Justification = 'Interface type names are compared case-sensitively, as .NET writes them.')]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string] $Path,
        [string] $SourceFile = $Path
    )
    # System.Net.NetworkInformation.NetworkInterfaceType names (learn.microsoft.com); the collector writes a number as
    # text for a type .NET does not name.
    $knownTypes = New-Object System.Collections.Hashtable ([System.StringComparer]::Ordinal)
    foreach ($name in 'Unknown', 'Ethernet', 'TokenRing', 'Fddi', 'BasicIsdn', 'PrimaryIsdn', 'Ppp', 'Loopback', 'Ethernet3Megabit',
        'Slip', 'Atm', 'GenericModem', 'FastEthernetT', 'Isdn', 'FastEthernetFx', 'Wireless80211', 'AsymmetricDsl', 'RateAdaptDsl',
        'SymmetricDsl', 'VeryHighSpeedDsl', 'IPOverAtm', 'GigabitEthernet', 'Tunnel', 'MultiRateSymmetricDsl',
        'HighPerformanceSerialBus', 'Wman', 'Wwanpp', 'Wwanpp2') { $knownTypes[$name] = $true }
    $adapterFields = 'name', 'description', 'type', 'status', 'linkSpeedBps', 'macAddress', 'dhcpEnabled', 'ipv4', 'ipv6', 'gateways', 'dnsServers', 'dnsSuffix'
    $template = [pscustomobject]@{
        PSTypeName   = 'IntuneTroubleshooter.NetworkAdapter'
        Name         = $null
        Description  = $null
        Type         = $null
        Status       = $null
        LinkSpeedBps = $null
        MacAddress   = $null
        DhcpEnabled  = $null
        IPv4         = $null
        IPv6         = $null
        Gateways     = $null
        DnsServers   = $null
        DnsSuffix    = $null
        Unrecognised = $null
    }
    $addressTemplate = [pscustomobject]@{ PSTypeName = 'IntuneTroubleshooter.NetworkAddress'; Address = $null; PrefixLength = $null }
    $captured = $null
    $adapters = [object[]]@()
    $malformed = 0
    $failure = $null
    $warnings = New-Object 'System.Collections.Generic.List[string]'
    # Ordinal, so notes that differ only in case ('up' and 'UP') are counted apart, as found.
    $noteCounts = New-Object System.Collections.Hashtable ([System.StringComparer]::Ordinal)
    try {
        $document = ConvertFrom-ITJson -Text (Read-ITTextFile -Path $Path)
        if ($document -isnot [System.Management.Automation.PSCustomObject]) { throw 'The file does not hold a JSON object.' }
        $time = Resolve-ITCapturedUtc -Document $document -Path $Path
        $captured = $time.Utc
        if ($time.Warning) { $warnings.Add($time.Warning) }
        $list = Get-ITJsonArray (Get-ITPropertyValue $document adapters)
        if ($null -eq $list) { $warnings.Add('adapters is missing, so no adapter is known.'); $list = @() }
        elseif ($list -is [System.Management.Automation.PSCustomObject]) { $warnings.Add('adapters is one object, not a list; it is read as a list of one.'); $list = @($list) }
        elseif ($list -isnot [array]) { $warnings.Add("adapters is not a list (found '$(Format-ITFoundValue $list)'), so no adapter is known."); $malformed++; $list = @() }

        $adapters = [object[]]@(foreach ($adapter in $list) {
                if ($adapter -isnot [System.Management.Automation.PSCustomObject]) { $malformed++; continue }
                $fields = @{}
                foreach ($property in $adapter.PSObject.Properties) { $fields[$property.Name] = $property }
                $notes = @()
                foreach ($field in $adapterFields) { if ($null -eq $fields[$field]) { $notes += "missing field '$field'" } }
                $item = $template.PSObject.Copy()

                $value = $fields['name']
                if ($null -ne $value) { $value = $value.Value }
                if ($value -is [string] -and $value) { $item.Name = $value }
                elseif ($null -ne $fields['name']) { $notes += "name '$(Format-ITFoundValue $value)' is not text" }
                $value = $fields['description']
                if ($null -ne $value -and $null -ne $value.Value) { $item.Description = [string]$value.Value }
                $value = $fields['type']
                if ($null -ne $value) {
                    $value = $value.Value
                    $item.Type = $value
                    if (-not ($value -is [string] -and ($knownTypes[$value] -or $value -match '^[0-9]+$'))) { $notes += "unrecognised type '$(Format-ITFoundValue $value)'" }
                }
                $value = $fields['status']
                if ($null -ne $value) {
                    $value = $value.Value
                    $item.Status = $value
                    if (-not ($value -is [string] -and $value -ceq 'Up')) { $notes += "unrecognised status '$(Format-ITFoundValue $value)'" }
                }
                $value = $fields['linkSpeedBps']
                if ($null -ne $value -and $null -ne $value.Value) {
                    $value = $value.Value
                    # A [double] of 2^63 passes -le [long]::MaxValue (the comparison is made as doubles) but is more
                    # than a [long] holds, and the cast would end the reading of the whole file.
                    if (($value -is [int] -or $value -is [long] -or $value -is [decimal] -or $value -is [double]) -and $value -ge 0 -and $value % 1 -eq 0 -and $value -le [long]::MaxValue -and -not ($value -is [double] -and $value -ge [double][long]::MaxValue)) { $item.LinkSpeedBps = [long]$value }
                    else { $notes += "linkSpeedBps '$(Format-ITFoundValue $value)' is not a speed" }
                }
                $value = $fields['macAddress']
                if ($null -ne $value -and $null -ne $value.Value) {
                    $value = $value.Value
                    $item.MacAddress = [string]$value
                    if (-not ($value -is [string] -and $value -match '^(?-i)[0-9A-F]{2}(?:-[0-9A-F]{2})*$')) { $notes += "macAddress '$(Format-ITFoundValue $value)' is not upper-case hex pairs separated by '-'" }
                }
                $value = $fields['dhcpEnabled']
                if ($null -ne $value -and $null -ne $value.Value) {
                    $value = $value.Value
                    if ($value -is [bool]) { $item.DhcpEnabled = $value } else { $notes += "dhcpEnabled '$(Format-ITFoundValue $value)' is not true or false" }
                }
                $value = $fields['dnsSuffix']
                if ($null -ne $value -and $null -ne $value.Value) { $item.DnsSuffix = [string]$value.Value }

                # The lists: addresses as {address, prefixLength}, gateways and DNS servers as text. 5.1 can write a
                # list as {"value": [...], "Count": n}, which Get-ITJsonArray unwraps (only then is it called).
                foreach ($field in 'ipv4', 'ipv6', 'gateways', 'dnsServers') {
                    $value = $fields[$field]
                    $entries = @()
                    if ($null -ne $value) {
                        $value = $value.Value
                        if ($value -is [System.Management.Automation.PSCustomObject]) { $value = Get-ITJsonArray $value }
                        if ($null -eq $value) { $notes += "$field is null, not a list" }
                        elseif ($value -isnot [array]) { $notes += "$field '$(Format-ITFoundValue $value)' is not a list" }
                        elseif ($field -eq 'ipv4' -or $field -eq 'ipv6') {
                            $limit = 32
                            if ($field -eq 'ipv6') { $limit = 128 }
                            $entries = @(foreach ($entry in $value) {
                                    $address = $null
                                    $prefix = $null
                                    if ($entry -is [System.Management.Automation.PSCustomObject]) {
                                        # An item without address or prefixLength (a missing property is an error in
                                        # strict mode) reads as no address, which the note below reports with the item.
                                        try { $address = $entry.address; $prefix = $entry.prefixLength } catch { $address = $null }
                                    }
                                    if ($address -is [string] -and $address -and $prefix -is [int] -and $prefix -ge 0 -and $prefix -le $limit) {
                                        $copy = $addressTemplate.PSObject.Copy()
                                        $copy.Address = $address
                                        $copy.PrefixLength = $prefix
                                        $copy
                                    }
                                    else { $notes += "$field item '$(Format-ITFoundValue $entry)' is not an address with a prefix length of 0 to $limit" }
                                })
                        }
                        else {
                            $entries = [string[]]@(foreach ($entry in $value) {
                                    if ($entry -is [string] -and $entry) { $entry } else { $notes += "$field item '$(Format-ITFoundValue $entry)' is not text" }
                                })
                        }
                    }
                    if ($field -eq 'ipv4') { $item.IPv4 = [object[]]$entries }
                    elseif ($field -eq 'ipv6') { $item.IPv6 = [object[]]$entries }
                    elseif ($field -eq 'gateways') { $item.Gateways = [string[]]$entries }
                    else { $item.DnsServers = [string[]]$entries }
                }
                $item.Unrecognised = [string[]]$notes
                foreach ($note in $notes) { $noteCounts[$note] = 1 + [int]$noteCounts[$note] }
                $item
            })
    }
    catch { $failure = $_.Exception.GetBaseException().Message }
    if ($malformed -and $null -eq $failure) { $warnings.Add("$malformed adapter(s) are not objects and were left out.") }
    foreach ($note in @($noteCounts.Keys | Sort-Object)) { $warnings.Add("Adapter $($note): $($noteCounts[$note]) adapter(s).") }

    [pscustomobject]@{
        PSTypeName  = 'IntuneTroubleshooter.NetworkSnapshot'
        Path        = $SourceFile
        CapturedUtc = $captured
        Adapters    = $adapters
        Malformed   = $malformed
        Warnings    = $warnings.ToArray()
        Error       = $failure
    }
}

function Read-ITConnectivityCheck {
    <#
    .SYNOPSIS
        Reads one connectivity check written by the Autopilot collector: which Microsoft endpoints the device reached.
    .DESCRIPTION
        A check is connectivity/<yyyyMMddTHHmmssZ>.json: {capturedUtc, trigger, listDate, durationMs,
        proxy:{winHttp, mode, error}, results:[{id, service, purpose, host, port, protocol, pattern, outcome, failedStep,
        reason, dns, tcp, tls, http}]}. A step (dns, tcp, tls, http) that did not run is null.

        The collector (0.3.0) also writes two fields beyond that contract, which are read when present and not asked
        for otherwise: tcp.viaProxy (the proxy the connection went to, '<host>:<port>', or null) and, on a UDP result, a
        udp step {ok, address, ms, error} (the SNTP request to time.windows.com, whose failure is failedStep Udp). Only
        a UDP result with outcome Success, or failedStep Udp, needs its udp step: without it nothing shows the outcome.

        A step's error is kept whatever its ok: the collector writes a note with ok true where it does not change the
        outcome (a connection whose address could not be read; a plain-HTTP endpoint that answered 403 through the
        proxy, which the proxy may have sent itself).

        A check made on the device by New-IntuneDiagnosticPackage has trigger Local and one more field, ranAs {account,
        elevated}: it ran as the signed-in account, not as SYSTEM. RanAs is that account kind (System, Administrator,
        Service or StandardUser, or Root for a check the macOS collector made) and Elevated whether it was elevated; for a check with trigger Start, Failure or End and
        no ranAs, which only the collector writes, RanAs is System, the only account the collector runs as (ADR-0018).

        Values are kept as found. A value outside the contract is never taken as normal: it is listed in the result's
        (or the check's) Unrecognised and, counted, in Warnings, with what was found cut to 100 characters. That covers
        trigger other than Start, Failure, End or Local; ranAs that is not an object, or a Local check without it; an
        account or elevated in ranAs that is not recognised;
        proxy mode other than Direct, Proxy or Unknown; protocol other than https, http, tcp or udp; outcome other than
        Success, Failed or NotTested; failedStep other than null, Dns, Tcp, Tls, Http or Udp; an outcome that contradicts
        failedStep or the steps (a Success without every step of its protocol, or with one whose ok is false, except
        dns.ok false through a proxy; a Failed whose named step is missing or has ok true); a port outside 1 to 65535; a
        step's ok that is not true or false (it then reads as empty, never as true); a missing field; and a field of the
        wrong kind. The steps of a Success are dns, tcp, tls and http for https; dns, tcp and http for http; dns and tcp
        for tcp; dns and udp for udp. service is open text: the collector's list of services can grow. A result that is
        not an object counts as Malformed. Fields the module does not know are ignored.

        Results are read without a function call per result, as DEVELOPING.md asks of a loop per record.
        This function must not use module state: it also runs in parallel runspaces.
    .OUTPUTS
        IntuneTroubleshooter.ConnectivityCheck: Path, CapturedUtc, Trigger, RanAs, Elevated, ListDate, DurationMs, Proxy,
        Results, Unrecognised, Malformed, Warnings, Error.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseLiteralInitializerForHashtable', '', Justification = 'Values of the contract are compared case-sensitively.')]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string] $Path,
        [string] $SourceFile = $Path
    )
    $allowed = @{}
    foreach ($set in @(
            @('trigger', 'Start', 'Failure', 'End', 'Local'), @('mode', 'Direct', 'Proxy', 'Unknown'), @('protocol', 'https', 'http', 'tcp', 'udp'),
            @('outcome', 'Success', 'Failed', 'NotTested'), @('failedStep', 'Dns', 'Tcp', 'Tls', 'Http', 'Udp'))) {
        $values = New-Object System.Collections.Hashtable ([System.StringComparer]::Ordinal)
        foreach ($value in $set[1..($set.Count - 1)]) { $values[$value] = $true }
        $allowed[$set[0]] = $values
    }
    # The steps a Success has run, by protocol, as the collector runs them.
    $successSteps = New-Object System.Collections.Hashtable ([System.StringComparer]::Ordinal)
    $successSteps['https'] = @('dns', 'tcp', 'tls', 'http')
    $successSteps['http'] = @('dns', 'tcp', 'http')
    $successSteps['tcp'] = @('dns', 'tcp')
    $successSteps['udp'] = @('dns', 'udp')
    $resultFields = 'id', 'service', 'purpose', 'host', 'port', 'protocol', 'pattern', 'outcome', 'failedStep', 'reason', 'dns', 'tcp', 'tls', 'http'
    $template = [pscustomobject]@{
        PSTypeName   = 'IntuneTroubleshooter.ConnectivityResult'
        Id           = $null
        Service      = $null
        Purpose      = $null
        Host         = $null
        Port         = $null
        Protocol     = $null
        Pattern      = $null
        Outcome      = $null
        FailedStep   = $null
        Reason       = $null
        Dns          = $null
        Tcp          = $null
        Tls          = $null
        Http         = $null
        Udp          = $null
        Unrecognised = $null
    }
    $stepTemplates = @{
        dns  = [pscustomobject]@{ PSTypeName = 'IntuneTroubleshooter.ConnectivityDns'; Ok = $null; Addresses = $null; Ms = $null; Error = $null }
        tcp  = [pscustomobject]@{ PSTypeName = 'IntuneTroubleshooter.ConnectivityTcp'; Ok = $null; Address = $null; ViaProxy = $null; Ms = $null; Error = $null }
        tls  = [pscustomobject]@{ PSTypeName = 'IntuneTroubleshooter.ConnectivityTls'; Ok = $null; Protocol = $null; Subject = $null; Issuer = $null; NotAfter = $null; PolicyErrors = $null; Ms = $null; Error = $null }
        http = [pscustomobject]@{ PSTypeName = 'IntuneTroubleshooter.ConnectivityHttp'; Ok = $null; Status = $null; Ms = $null; Error = $null }
        udp  = [pscustomobject]@{ PSTypeName = 'IntuneTroubleshooter.ConnectivityUdp'; Ok = $null; Address = $null; Ms = $null; Error = $null }
    }
    $culture = [System.Globalization.CultureInfo]::InvariantCulture
    $utcStyles = [System.Globalization.DateTimeStyles]'AdjustToUniversal, AssumeUniversal'
    $parsedTime = [datetime]::MinValue

    $captured = $null
    $trigger = $null
    $ranAs = $null
    $ranElevated = $null
    $listDate = $null
    $duration = $null
    $proxy = $null
    $results = [object[]]@()
    $documentNotes = New-Object 'System.Collections.Generic.List[string]'
    $malformed = 0
    $failure = $null
    $warnings = New-Object 'System.Collections.Generic.List[string]'
    $noteCounts = New-Object System.Collections.Hashtable ([System.StringComparer]::Ordinal)
    try {
        $document = ConvertFrom-ITJson -Text (Read-ITTextFile -Path $Path)
        if ($document -isnot [System.Management.Automation.PSCustomObject]) { throw 'The file does not hold a JSON object.' }
        $time = Resolve-ITCapturedUtc -Document $document -Path $Path
        $captured = $time.Utc
        if ($time.Warning) { $warnings.Add($time.Warning) }

        $trigger = Get-ITPropertyValue $document trigger
        if (-not ($trigger -is [string] -and $allowed['trigger'][$trigger])) { $documentNotes.Add("unrecognised trigger '$(Format-ITFoundValue $trigger)'") }
        # Who ran the check. The collector runs only as SYSTEM and writes no ranAs; New-IntuneDiagnosticPackage runs as
        # the signed-in account, writes trigger Local and ranAs {account, elevated}.
        $ranAsValue = Get-ITPropertyValue $document ranAs
        if ($null -eq $ranAsValue) {
            if ($trigger -ceq 'Local') { $documentNotes.Add("missing field 'ranAs', which a check with trigger Local has") }
            elseif ($trigger -is [string] -and $allowed['trigger'][$trigger]) { $ranAs = 'System' }
        }
        elseif ($ranAsValue -is [System.Management.Automation.PSCustomObject]) {
            $account = Get-ITPropertyValue $ranAsValue account
            # Root is the account of a check the macOS collector made: its script runs as root only.
            if ($account -is [string] -and @('System', 'Administrator', 'Service', 'StandardUser', 'Root') -ccontains $account) { $ranAs = $account }
            else { $documentNotes.Add("unrecognised ranAs.account '$(Format-ITFoundValue $account)'") }
            $elevatedValue = Get-ITPropertyValue $ranAsValue elevated
            if ($elevatedValue -is [bool]) { $ranElevated = $elevatedValue }
            else { $documentNotes.Add("ranAs.elevated '$(Format-ITFoundValue $elevatedValue)' is not true or false") }
        }
        else { $documentNotes.Add("ranAs '$(Format-ITFoundValue $ranAsValue)' is not an object") }
        $listText = Get-ITPropertyValue $document listDate
        if ($listText -is [string] -and [datetime]::TryParseExact($listText, 'yyyy-MM-dd', $culture, [System.Globalization.DateTimeStyles]::None, [ref] $parsedTime)) { $listDate = $parsedTime }
        elseif ($listText -is [datetime]) { $listDate = $listText.Date }
        else { $documentNotes.Add("listDate '$(Format-ITFoundValue $listText)' is not a date (yyyy-MM-dd)") }
        $duration = Get-ITPropertyValue $document durationMs
        if ($null -ne $duration -and -not (($duration -is [int] -or $duration -is [long] -or $duration -is [decimal] -or $duration -is [double]) -and $duration -ge 0)) {
            $documentNotes.Add("durationMs '$(Format-ITFoundValue $duration)' is not a duration")
            $duration = $null
        }
        elseif ($null -eq $duration) { $documentNotes.Add("missing field 'durationMs'") }

        $proxyValue = Get-ITPropertyValue $document proxy
        $proxy = [pscustomobject]@{ PSTypeName = 'IntuneTroubleshooter.ConnectivityProxy'; WinHttp = $null; Mode = $null; Error = $null }
        if ($proxyValue -is [System.Management.Automation.PSCustomObject]) {
            $winHttp = Get-ITPropertyValue $proxyValue winHttp
            if ($null -ne $winHttp) { $proxy.WinHttp = [string]$winHttp }
            $proxy.Mode = Get-ITPropertyValue $proxyValue mode
            if (-not ($proxy.Mode -is [string] -and $allowed['mode'][$proxy.Mode])) { $documentNotes.Add("unrecognised proxy mode '$(Format-ITFoundValue $proxy.Mode)'") }
            $proxyError = Get-ITPropertyValue $proxyValue error
            if ($null -ne $proxyError) { $proxy.Error = [string]$proxyError }
            # A check from a Mac has no WinHTTP setting: it names the proxy server it used, or null (proxy.server).
            if ($null -ne $proxyValue.PSObject.Properties['server']) {
                $proxyServer = Get-ITPropertyValue $proxyValue server
                Add-Member -InputObject $proxy -NotePropertyName Server -NotePropertyValue $(if ($null -ne $proxyServer) { Format-ITFoundValue $proxyServer 300 })
            }
        }
        else { $documentNotes.Add("proxy '$(Format-ITFoundValue $proxyValue)' is not an object, so the proxy in use is unknown") }

        $list = Get-ITJsonArray (Get-ITPropertyValue $document results)
        if ($null -eq $list) { $documentNotes.Add("missing field 'results'"); $list = @() }
        elseif ($list -is [System.Management.Automation.PSCustomObject]) { $documentNotes.Add('results is one object, not a list; it is read as a list of one'); $list = @($list) }
        elseif ($list -isnot [array]) { $documentNotes.Add("results '$(Format-ITFoundValue $list)' is not a list"); $malformed++; $list = @() }

        $results = [object[]]@(foreach ($result in $list) {
                if ($result -isnot [System.Management.Automation.PSCustomObject]) { $malformed++; continue }
                $fields = @{}
                foreach ($property in $result.PSObject.Properties) { $fields[$property.Name] = $property }
                $notes = @()
                foreach ($field in $resultFields) { if ($null -eq $fields[$field]) { $notes += "missing field '$field'" } }
                $item = $template.PSObject.Copy()

                $value = $fields['id']
                if ($null -ne $value -and $null -ne $value.Value) { $item.Id = [string]$value.Value }
                $value = $fields['service']
                if ($null -ne $value -and $null -ne $value.Value) { $item.Service = [string]$value.Value }
                $value = $fields['purpose']
                if ($null -ne $value -and $null -ne $value.Value) { $item.Purpose = [string]$value.Value }
                # host is null when there was nothing to test: a wildcard with no documented host (pattern holds it), the
                # peer-to-peer port, or no Connected Cache server. Only a result that was tested must name its host.
                $value = $fields['host']
                $outcomeField = $fields['outcome']
                # A string only: -ceq would turn 'Success' into $true to compare it with a boolean outcome.
                $tested = $null -ne $outcomeField -and $outcomeField.Value -is [string] -and ($outcomeField.Value -ceq 'Success' -or $outcomeField.Value -ceq 'Failed')
                if ($null -ne $value) {
                    $value = $value.Value
                    if ($value -is [string] -and $value) { $item.Host = $value }
                    elseif ($null -ne $value) { $notes += "host '$(Format-ITFoundValue $value)' is not a name" }
                    elseif ($tested) { $notes += "host is null, but the result is '$(Format-ITFoundValue $outcomeField.Value)'" }
                }
                $value = $fields['port']
                if ($null -ne $value) {
                    $value = $value.Value
                    if ($value -is [int] -and $value -ge 1 -and $value -le 65535) { $item.Port = $value } else { $notes += "port '$(Format-ITFoundValue $value)' is not 1 to 65535" }
                }
                $value = $fields['protocol']
                if ($null -ne $value) {
                    $value = $value.Value
                    $item.Protocol = $value
                    if (-not ($value -is [string] -and $allowed['protocol'][$value])) { $notes += "unrecognised protocol '$(Format-ITFoundValue $value)'" }
                }
                $value = $fields['pattern']
                if ($null -ne $value -and $null -ne $value.Value) { $item.Pattern = [string]$value.Value }
                $value = $fields['outcome']
                if ($null -ne $value) {
                    $value = $value.Value
                    $item.Outcome = $value
                    if (-not ($value -is [string] -and $allowed['outcome'][$value])) { $notes += "unrecognised outcome '$(Format-ITFoundValue $value)'" }
                }
                $value = $fields['failedStep']
                if ($null -ne $value -and $null -ne $value.Value) {
                    $value = $value.Value
                    $item.FailedStep = $value
                    if (-not ($value -is [string] -and $allowed['failedStep'][$value])) { $notes += "unrecognised failedStep '$(Format-ITFoundValue $value)'" }
                }
                # Only a recognised outcome is checked against the rest, and as a string: -eq would turn 'Failed' into
                # $true to compare it with a boolean outcome.
                $outcome = $item.Outcome
                if (-not ($outcome -is [string] -and $allowed['outcome'][$outcome])) { $outcome = $null }
                if ($outcome -ceq 'Failed' -and $null -eq $item.FailedStep) { $notes += "outcome 'Failed' without a failedStep" }
                elseif ($outcome -ceq 'Success' -and $null -ne $item.FailedStep) { $notes += "outcome 'Success' with failedStep '$(Format-ITFoundValue $item.FailedStep)'" }
                $value = $fields['reason']
                if ($null -ne $value -and $null -ne $value.Value) { $item.Reason = [string]$value.Value }

                # The steps, each null when it did not run. udp is beyond the contract and only on UDP results, so its
                # absence is not reported.
                foreach ($stepName in 'dns', 'tcp', 'tls', 'http', 'udp') {
                    $value = $fields[$stepName]
                    if ($null -eq $value -or $null -eq $value.Value) { continue }
                    $value = $value.Value
                    if ($value -isnot [System.Management.Automation.PSCustomObject]) { $notes += "$stepName '$(Format-ITFoundValue $value)' is not an object"; continue }
                    $stepFields = @{}
                    foreach ($property in $value.PSObject.Properties) { $stepFields[$property.Name] = $property.Value }
                    $step = $stepTemplates[$stepName].PSObject.Copy()
                    $ok = $stepFields['ok']
                    if ($ok -is [bool]) { $step.Ok = $ok } else { $notes += "$stepName.ok '$(Format-ITFoundValue $ok)' is not true or false" }
                    $ms = $stepFields['ms']
                    if ($null -ne $ms) {
                        if (($ms -is [int] -or $ms -is [long] -or $ms -is [decimal] -or $ms -is [double]) -and $ms -ge 0) { $step.Ms = $ms } else { $notes += "$stepName.ms '$(Format-ITFoundValue $ms)' is not a duration" }
                    }
                    if ($null -ne $stepFields['error']) { $step.Error = [string]$stepFields['error'] }
                    if ($stepName -eq 'dns') {
                        $addresses = $stepFields['addresses']
                        if ($addresses -is [System.Management.Automation.PSCustomObject]) { $addresses = Get-ITJsonArray $addresses }
                        if ($null -ne $addresses -and $addresses -isnot [array]) { $notes += "dns.addresses '$(Format-ITFoundValue $addresses)' is not a list"; $addresses = $null }
                        $step.Addresses = [string[]]@(foreach ($address in $addresses) { if ($address -is [string]) { $address } else { $notes += "dns.addresses item '$(Format-ITFoundValue $address)' is not text" } })
                        $item.Dns = $step
                    }
                    elseif ($stepName -eq 'tcp') {
                        if ($null -ne $stepFields['address']) { $step.Address = [string]$stepFields['address'] }
                        $viaProxy = $stepFields['viaProxy']
                        if ($viaProxy -is [string]) { $step.ViaProxy = $viaProxy }
                        elseif ($null -ne $viaProxy) { $notes += "tcp.viaProxy '$(Format-ITFoundValue $viaProxy)' is not text" }
                        $item.Tcp = $step
                    }
                    elseif ($stepName -eq 'udp') {
                        if ($null -ne $stepFields['address']) { $step.Address = [string]$stepFields['address'] }
                        $item.Udp = $step
                    }
                    elseif ($stepName -eq 'tls') {
                        if ($null -ne $stepFields['protocol']) { $step.Protocol = [string]$stepFields['protocol'] }
                        if ($null -ne $stepFields['subject']) { $step.Subject = [string]$stepFields['subject'] }
                        if ($null -ne $stepFields['issuer']) { $step.Issuer = [string]$stepFields['issuer'] }
                        $notAfter = $stepFields['notAfter']
                        if ($notAfter -is [datetime]) { $step.NotAfter = $notAfter.ToUniversalTime() }
                        elseif ($notAfter -is [string] -and [datetime]::TryParse($notAfter, $culture, $utcStyles, [ref] $parsedTime)) { $step.NotAfter = [datetime]::SpecifyKind($parsedTime, [System.DateTimeKind]::Utc) }
                        # curl's form, which the macOS collector writes as it finds it: 'Mar 15 23:59:59 2027 GMT', with two spaces before a day below 10.
                        elseif ($notAfter -is [string] -and [datetime]::TryParseExact(($notAfter -replace '\s+', ' ').Trim(), "MMM d HH:mm:ss yyyy 'GMT'", $culture, $utcStyles, [ref] $parsedTime)) { $step.NotAfter = [datetime]::SpecifyKind($parsedTime, [System.DateTimeKind]::Utc) }
                        elseif ($null -ne $notAfter) { $notes += "tls.notAfter '$(Format-ITFoundValue $notAfter)' is not a time" }
                        $policyErrors = $stepFields['policyErrors']
                        if ($policyErrors -is [System.Management.Automation.PSCustomObject]) { $policyErrors = Get-ITJsonArray $policyErrors }
                        if ($null -ne $policyErrors -and $policyErrors -isnot [array]) { $notes += "tls.policyErrors '$(Format-ITFoundValue $policyErrors)' is not a list"; $policyErrors = $null }
                        $step.PolicyErrors = [string[]]@(foreach ($policyError in $policyErrors) { [string]$policyError })
                        $item.Tls = $step
                    }
                    else {
                        $status = $stepFields['status']
                        if ($status -is [int] -and $status -ge 100 -and $status -le 599) { $step.Status = $status }
                        elseif ($null -ne $status) { $notes += "http.status '$(Format-ITFoundValue $status)' is not an HTTP status code" }
                        $item.Http = $step
                    }
                }

                # The outcome must agree with the steps, as the collector writes them. A Success ran every step of its
                # protocol and each was ok, except a local name lookup that failed for a connection through a proxy
                # (the proxy looks the name up). A Failed has the step it names, and that step is not ok. An ok that is
                # not true or false is noted above and not again here.
                $protocol = $item.Protocol
                if ($outcome -ceq 'Success' -and $protocol -is [string] -and $successSteps[$protocol]) {
                    foreach ($stepName in $successSteps[$protocol]) {
                        $step = $item.$stepName
                        if ($null -eq $step) { $notes += "outcome 'Success', but the $stepName step is missing" }
                        elseif ($step.Ok -is [bool] -and -not $step.Ok) {
                            if ($stepName -ne 'dns') { $notes += "outcome 'Success', but $stepName.ok is false" }
                            elseif (-not ($null -ne $item.Tcp -and $item.Tcp.ViaProxy)) { $notes += "outcome 'Success', but dns.ok is false and the connection was not through a proxy" }
                        }
                    }
                }
                elseif ($outcome -ceq 'Failed' -and $item.FailedStep -is [string] -and $allowed['failedStep'][$item.FailedStep]) {
                    $stepName = $item.FailedStep.ToLowerInvariant()
                    $step = $item.$stepName
                    if ($null -eq $step) { $notes += "outcome 'Failed' at '$(Format-ITFoundValue $item.FailedStep)', but the $stepName step is missing" }
                    elseif ($step.Ok -is [bool] -and $step.Ok) { $notes += "outcome 'Failed' at '$(Format-ITFoundValue $item.FailedStep)', but $stepName.ok is true" }
                }
                $item.Unrecognised = [string[]]$notes
                foreach ($note in $notes) { $noteCounts[$note] = 1 + [int]$noteCounts[$note] }
                $item
            })
    }
    catch { $failure = $_.Exception.GetBaseException().Message }
    foreach ($note in $documentNotes) { $warnings.Add("Check: $note.") }
    if ($malformed -and $null -eq $failure) { $warnings.Add("$malformed result(s) are not objects and were left out.") }
    foreach ($note in @($noteCounts.Keys | Sort-Object)) { $warnings.Add("Result $($note): $($noteCounts[$note]) result(s).") }

    [pscustomobject]@{
        PSTypeName   = 'IntuneTroubleshooter.ConnectivityCheck'
        Path         = $SourceFile
        CapturedUtc  = $captured
        Trigger      = $trigger
        RanAs        = $ranAs
        Elevated     = $ranElevated
        ListDate     = $listDate
        DurationMs   = $duration
        Proxy        = $proxy
        Results      = $results
        Unrecognised = $documentNotes.ToArray()
        Malformed    = $malformed
        Warnings     = $warnings.ToArray()
        Error        = $failure
    }
}
