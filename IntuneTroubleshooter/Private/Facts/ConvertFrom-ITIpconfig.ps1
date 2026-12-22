function ConvertFrom-ITIpconfig {
    <#
    .SYNOPSIS
        Reads the output of 'ipconfig /all' from a package: the host name and each adapter with its addresses,
        gateways and DNS servers.
    .DESCRIPTION
        The layout is Observed, not documented: a title line ('Windows IP Configuration'), host lines, then for each
        adapter a header line '<kind> adapter <name>:' followed by indented '<label> . . . : <value>' lines, where a
        value can continue on further indented lines (gateways, DNS servers). Labels are in the device's language and
        are read only as the English labels of Data/Facts/Device.json.

        Nothing is guessed:
        - Output without the title line is not recognised (Recognised false): it may be in another language.
        - A header line that is not '<known kind> adapter <name>:' is kept as an adapter of Kind 'Unrecognised', with the
          line in its Unrecognised, so the adapter is not lost.
        - A label this module does not know is listed in the adapter's Unrecognised and counted in Warnings.
        - An address suffix other than (Preferred), (Deprecated), (Tentative) or (Duplicate) is kept in the address.
        Virtual is true when the adapter's name or description matches the virtual adapter patterns of Device.json
        (such as a Hyper-V virtual switch); a host whose only gateway is on a virtual switch cannot be told apart from
        the physical adapter behind it, so that is reported, not guessed.
    .OUTPUTS
        An object with SourceFile, Recognised, HostName, Adapters and Warnings.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseLiteralInitializerForHashtable', '', Justification = 'Labels are compared ordinally, as written.')]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyString()][string] $Text,
        [Parameter(Mandatory)][string] $SourceFile,
        [Parameter(Mandatory)] $Catalog
    )
    $settings = $Catalog.ipconfig
    $labels = New-Object System.Collections.Hashtable ([System.StringComparer]::Ordinal)
    foreach ($property in $settings.labels.PSObject.Properties) { $labels[$property.Name] = [string]$property.Value }
    $listFields = New-Object System.Collections.Hashtable ([System.StringComparer]::Ordinal)
    foreach ($field in $settings.listFields) { $listFields[[string]$field] = $true }
    $warnings = New-Object 'System.Collections.Generic.List[string]'
    $unknownLabels = New-Object System.Collections.Hashtable ([System.StringComparer]::Ordinal)

    $lines = $Text.Replace("`r`n", "`n").Replace("`r", "`n").Split([char]"`n")
    $titleFound = $false
    $hostValues = New-Object System.Collections.Hashtable ([System.StringComparer]::Ordinal)
    $adapters = New-Object 'System.Collections.Generic.List[object]'
    $current = $null
    $lastField = $null
    $labelPattern = '^\s{2,}(?<label>[^.:]*[^.: ])[ .]*:\s?(?<value>.*)$'
    for ($index = 0; $index -lt $lines.Length; $index++) {
        $line = $lines[$index].TrimEnd()
        if ($line.Length -eq 0) { continue }
        if ($line -eq $settings.title) { $titleFound = $true; continue }
        if ($line[0] -ne [char]' ') {
            $lastField = $null
            $current = [ordered]@{
                Name = $null; Kind = $null; Line = $index + 1; Header = $line
                Fields = (New-Object System.Collections.Hashtable ([System.StringComparer]::Ordinal))
                Unrecognised = (New-Object 'System.Collections.Generic.List[string]')
            }
            if ($line -match $settings.adapterHeader) {
                $current.Name = $Matches['name']
                $current.Kind = $Matches['kind']
            }
            else {
                $current.Name = $line.TrimEnd(':')
                $current.Kind = 'Unrecognised'
                $current.Unrecognised.Add("header line '$(Format-ITFoundValue $line)' is not '<kind> adapter <name>:'")
            }
            $adapters.Add($current)
            continue
        }
        $target = $hostValues
        if ($null -ne $current) { $target = $current.Fields }
        # Labels are indented by three spaces and continuation values far more, under the value column; an IPv6 address
        # on a continuation line would otherwise read as '<label>:<value>'.
        $deep = $line -match '^\s{10,}\S'
        if (-not $deep -and $line -match $labelPattern) {
            $label = $Matches['label'].Trim()
            $value = $Matches['value'].Trim()
            $field = $labels[$label]
            if ($null -eq $field) {
                $unknownLabels[$label] = 1 + [int]$unknownLabels[$label]
                if ($null -ne $current) { $current.Unrecognised.Add("label '$(Format-ITFoundValue $label)' (line $($index + 1))") }
                $lastField = $null
                continue
            }
            $lastField = $field
            if ($listFields[$field]) {
                if ($null -eq $target[$field]) { $target[$field] = New-Object 'System.Collections.Generic.List[string]' }
                if ($value) { $target[$field].Add($value) }
            }
            elseif ($null -eq $target[$field]) { $target[$field] = $value }
            continue
        }
        # A continuation line: another value of the last list field (gateways, DNS servers).
        if ($null -ne $lastField -and $listFields[$lastField]) { $target[$lastField].Add($line.Trim()); continue }
        if ($null -ne $current) { $current.Unrecognised.Add("line $($index + 1) '$(Format-ITFoundValue $line.Trim())' is not '<label> . . . : <value>'") }
        else { $unknownLabels[$line.Trim()] = 1 + [int]$unknownLabels[$line.Trim()] }
    }
    if (-not $titleFound) { $warnings.Add("$SourceFile does not start with '$($settings.title)'; it may be in another language or not ipconfig /all output.") }
    $unknownKeys = [string[]]@($unknownLabels.Keys)
    [Array]::Sort($unknownKeys, [System.StringComparer]::Ordinal)
    foreach ($label in $unknownKeys) { $warnings.Add("Unrecognised line or label '$(Format-ITFoundValue $label)' in $SourceFile ($($unknownLabels[$label]) time(s)).") }

    $suffix = '\((Preferred|Deprecated|Tentative|Duplicate)\)$'
    $clean = { param($Values) [string[]]@(foreach ($value in $Values) { if ($value) { $value -replace $suffix, '' } }) }
    $result = foreach ($adapter in $adapters) {
        $fields = $adapter.Fields
        $description = $fields['Description']
        $virtual = $false
        foreach ($pattern in $settings.virtualDescriptions) { if ($description -and $description -match $pattern) { $virtual = $true } }
        foreach ($pattern in $settings.virtualNames) { if ($adapter.Name -match $pattern) { $virtual = $true } }
        $media = $fields['MediaState']
        $gateways = & $clean $fields['Gateways']
        [pscustomobject]@{
            PSTypeName      = 'IntuneTroubleshooter.IpconfigAdapter'
            Name            = $adapter.Name
            Kind            = $adapter.Kind
            Description     = $description
            MediaState      = $media
            Connected       = -not ($media -and $media -eq $settings.mediaDisconnected)
            PhysicalAddress = $fields['PhysicalAddress']
            DhcpEnabled     = $fields['DhcpEnabled']
            IPv4            = & $clean $fields['IPv4']
            IPv6            = & $clean $fields['IPv6']
            Gateways        = $gateways
            DnsServers      = & $clean $fields['DnsServers']
            DnsSuffix       = $fields['DnsSuffix']
            Virtual         = $virtual
            Line            = $adapter.Line
            Header          = $adapter.Header
            Unrecognised    = $adapter.Unrecognised.ToArray()
        }
    }
    [pscustomobject]@{
        PSTypeName = 'IntuneTroubleshooter.Ipconfig'
        SourceFile = $SourceFile
        Recognised = $titleFound
        HostName   = $hostValues['HostName']
        Adapters   = [object[]]@($result)
        Warnings   = $warnings.ToArray()
    }
}

function Get-ITConnectionFact {
    <#
    .SYNOPSIS
        Which connection the device used when the logs were gathered, from ipconfig /all (docs/REPORT-SPEC.md, Device
        headline): the connected adapter with a default gateway.
    .DESCRIPTION
        One such adapter: its name and description. Several: all of them, listed. One on a virtual switch (a Hyper-V
        vEthernet adapter, for example): said so, because the physical adapter behind the switch cannot be told from
        ipconfig. None: Not determined, never a guess.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Ipconfig, [Parameter(Mandatory)][string] $SourceFile)
    $withGateway = @(foreach ($adapter in $Ipconfig.Adapters) { if ($adapter.Connected -and @($adapter.Gateways).Count -gt 0) { $adapter } })
    if ($withGateway.Count -eq 0) {
        return New-ITFact -Name 'Connection' -Status NotDetermined -Source $SourceFile -Detail 'No connected adapter with a default gateway is listed.'
    }
    $parts = foreach ($adapter in $withGateway) {
        $text = "$($adapter.Name)$(if ($adapter.Description) { " ($($adapter.Description))" })"
        if ($adapter.Virtual) { $text += ', on a virtual switch: the physical adapter behind it is not shown by ipconfig' }
        $text
    }
    $detail = $null
    if ($withGateway.Count -gt 1) { $detail = "$($withGateway.Count) connected adapters have a default gateway; which one carried the traffic is not recorded." }
    $value = [pscustomobject]@{
        Text     = ($parts -join '; ')
        Adapters = [string[]]@($withGateway | ForEach-Object { $_.Name })
        Virtual  = [bool](@($withGateway | Where-Object { $_.Virtual }).Count)
    }
    New-ITFact -Name 'Connection' -Value $value -Source $SourceFile -Detail $detail
}
