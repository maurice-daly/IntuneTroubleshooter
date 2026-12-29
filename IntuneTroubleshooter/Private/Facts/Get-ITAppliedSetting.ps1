function Get-ITAppliedSetting {
    <#
    .SYNOPSIS
        The applied settings view: one record per setting in the policy store, with who set it and whether it applied,
        built as docs/design/SettingsView.md specifies.
    .DESCRIPTION
        Reads, each on its own (a source that fails is a problem with its name and message, and the others are still
        used): MDMDiagReport.xml (Xml:MDMDiagReport), the Admin log of the MDM provider (only the event IDs in
        Data/Facts/Settings.json), and Intune's node cache in the MDM registry dump (Registry:MdmDump). The records are
        made by ConvertTo-ITAppliedSetting. Without MDMDiagReport.xml there is no policy store to read: Evidence is
        NoEvidence with the reason, and settings named only by events are still listed. The registry dump's
        PolicyManager keys are not read as a fallback (SettingsView.md proposes it; not built).
    .OUTPUTS
        IntuneTroubleshooter.AppliedSettings (see ConvertTo-ITAppliedSetting) with Problems.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Session)
    $problems = New-Object 'System.Collections.Generic.List[object]'
    $catalog = $null
    $areas = $null
    try {
        $catalog = Get-ITFactCatalog -Name Settings
        $areas = Get-ITFactCatalog -Name SettingsAreas
    }
    catch {
        Add-ITFactProblem -List $problems -Area 'Settings' -Source 'Data/Facts' -Message (Get-ITErrorText $_)
        return [pscustomobject]@{ PSTypeName = 'IntuneTroubleshooter.AppliedSettings'; Evidence = 'NoEvidence'; Reason = 'The data files of the settings view could not be read.'; Settings = @(); Summary = $null; Findings = @(); Problems = $problems.ToArray() }
    }
    $sources = $catalog.sources

    $report = $null
    $reportFile = $null
    $reason = $null
    try {
        $report = Get-ITSourceData -Session $Session -Name $sources.report
        $status = Get-ITSourceStatus -Session $Session -Name $sources.report
        $files = @($status.Files)
        if ($files.Count) { $reportFile = $files[0] }
        foreach ($text in $status.Errors) { Add-ITFactProblem -List $problems -Area 'Settings' -Source $sources.report -Message $text }
        if ($null -eq $report) { $reason = $(if (@($status.Errors).Count) { "MDMDiagReport.xml could not be read: $(@($status.Errors) -join '; ')" } else { 'The package has no MDMDiagReport.xml (it is in the MDM diagnostics cab).' }) }
        elseif ($report -isnot [System.Xml.XmlDocument]) { $reason = 'MDMDiagReport.xml was not read as XML.'; $report = $null }
    }
    catch {
        $report = $null
        $reason = "MDMDiagReport.xml could not be read: $(Get-ITErrorText $_)"
        Add-ITFactProblem -List $problems -Area 'Settings' -Source $sources.report -Message (Get-ITErrorText $_)
    }

    $events = @()
    $logStatus = $null
    $ids = [int[]]@(foreach ($property in $catalog.events.PSObject.Properties) { [int]$property.Name })
    try {
        $events = Get-ITSourceData -Session $Session -Name $sources.adminLog -EventId $ids
        $logStatus = Get-ITSourceStatus -Session $Session -Name $sources.adminLog
        foreach ($text in $logStatus.Errors) { Add-ITFactProblem -List $problems -Area 'Settings' -Source $sources.adminLog -Message $text }
        foreach ($text in $logStatus.Warnings) { Add-ITFactProblem -List $problems -Area 'Settings' -Source $sources.adminLog -Message $text -Kind Unrecognised }
    }
    catch {
        $events = @()
        Add-ITFactProblem -List $problems -Area 'Settings' -Source $sources.adminLog -Message (Get-ITErrorText $_)
    }

    $nodes = $null
    try {
        $registry = Get-ITSourceData -Session $Session -Name $sources.registry
        foreach ($text in @((Get-ITSourceStatus -Session $Session -Name $sources.registry).Errors)) { Add-ITFactProblem -List $problems -Area 'Settings' -Source $sources.registry -Message $text }
        if ($null -ne $registry) { $nodes = Read-ITNodeCache -Registry $registry -Path $sources.nodeCache }
    }
    catch { Add-ITFactProblem -List $problems -Area 'Settings' -Source $sources.registry -Message (Get-ITErrorText $_) }

    $result = $null
    try {
        $result = ConvertTo-ITAppliedSetting -Report $report -ReportFile $reportFile -Events $events -NodeCache $nodes -Catalog $catalog -Areas $areas `
            -LogFirstUtc $(if ($null -ne $logStatus) { $logStatus.FirstUtc }) -LogLastUtc $(if ($null -ne $logStatus) { $logStatus.LastUtc }) -LogPresent:$(if ($null -ne $logStatus) { [bool]$logStatus.Present } else { $false })
    }
    catch {
        Add-ITFactProblem -List $problems -Area 'Settings' -Source $sources.report -Message "The settings could not be assembled: $(Get-ITErrorText $_)"
        return [pscustomobject]@{ PSTypeName = 'IntuneTroubleshooter.AppliedSettings'; Evidence = 'NoEvidence'; Reason = "The settings could not be assembled: $(Get-ITErrorText $_)"; Settings = @(); Summary = $null; Findings = @(); Problems = $problems.ToArray() }
    }
    if ($reason) { $result.Evidence = 'NoEvidence'; $result.Reason = $reason }
    foreach ($note in $result.Unrecognised) { Add-ITFactProblem -List $problems -Area 'Settings' -Source $(if ($reportFile) { $reportFile } else { $sources.report }) -Message $note -Kind Unrecognised }
    $result | Add-Member -NotePropertyName Problems -NotePropertyValue $problems.ToArray()
    $result
}

function Read-ITNodeCache {
    <#
    .SYNOPSIS
        Intune's node cache from a parsed registry: each node's URI and the value Intune expects there.
    .DESCRIPTION
        Keys <Path>\<n> with NodeUri and ExpectedValue (NodeCache CSP: the server sets NodeURI and ExpectedValue).
        URIs are percent-decoded where they are percent-encoded (Observed: %20). Returns the nodes in key order.
    #>
    [CmdletBinding()]
    [OutputType([System.Array])]
    param([Parameter(Mandatory)] $Registry, [Parameter(Mandatory)][string] $Path)
    $root = ConvertTo-ITRegistryPath -Path $Path
    $nodes = @(foreach ($key in @(Get-ITRegistryKey -Registry $Registry -Path $root -Recurse)) {
            $uri = $null
            $expected = $null
            $value = $null
            if ($key.Values.TryGetValue('NodeUri', [ref] $value)) { $uri = $value.Data }
            if ($null -eq $uri) { continue }
            $value = $null
            if ($key.Values.TryGetValue('ExpectedValue', [ref] $value)) { $expected = $value.Data }
            $decoded = [string]$uri
            # Expected outcome: a URI that cannot be un-escaped is kept as it was found, and is matched (or not) as that.
            if ($decoded.Contains('%')) { try { $decoded = [System.Uri]::UnescapeDataString($decoded) } catch { $decoded = [string]$uri } }
            [pscustomobject]@{ Uri = $decoded; Expected = $(if ($null -ne $expected) { [string]$expected }); Key = $key.Path }
        })
    , [object[]]$nodes
}

function Get-ITSettingSourceName {
    <#
    .SYNOPSIS
        Names each enrollment of MDMDiagReport.xml as the settings view shows it (Settings.json enrollmentTypes).
    .DESCRIPTION
        Children of Enrollments whose EnrollmentId is not a GUID (Context, Ownership, Status, ValidNodePaths) are
        skipped. A type the table does not list, a type that is not a number, or a known type whose ProviderID is not the
        one the table gives (another MDM server, for example) is named 'Unrecognised configuration source (type N)' or
        'MDM server <ProviderID> (type N)', never Intune, and noted as unrecognised.
    .OUTPUTS
        A hashtable from upper-case enrollment ID to an object with Id, Type, ProviderId, Name, WindowsName, Intune.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param([Parameter(Mandatory)] $Root, [Parameter(Mandatory)] $Catalog, [Parameter(Mandatory)][AllowEmptyCollection()] $Notes)
    $types = @{}
    foreach ($entry in $Catalog.enrollmentTypes) { $types[[int]$entry.type] = $entry }
    $map = @{}
    foreach ($enrollment in @($Root.SelectNodes('Enrollments/Enrollment'))) {
        $idNode = $enrollment.SelectSingleNode('EnrollmentId')
        if ($null -eq $idNode) { continue }
        $id = $idNode.InnerText.Trim()
        if ($id -notmatch '^\{?[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}?$') { continue }
        $id = $id.Trim('{', '}').ToUpperInvariant()
        $typeText = $(if ($null -ne $enrollment.SelectSingleNode('EnrollmentType')) { $enrollment.SelectSingleNode('EnrollmentType').InnerText.Trim() })
        $provider = $(if ($null -ne $enrollment.SelectSingleNode('ProviderID')) { $enrollment.SelectSingleNode('ProviderID').InnerText.Trim() })
        $type = 0
        $name = $null
        $windowsName = $null
        $intune = $false
        if (-not [int]::TryParse([string]$typeText, [System.Globalization.NumberStyles]::Integer, [cultureinfo]::InvariantCulture, [ref] $type)) {
            $type = $null
            $name = "Unrecognised configuration source (type '$(Format-ITFoundValue $typeText)')"
            $Notes.Add("Enrollment $id has EnrollmentType '$(Format-ITFoundValue $typeText)', which is not a number.")
        }
        elseif ($null -eq $types[$type]) {
            $name = "Unrecognised configuration source (type $type)"
            $Notes.Add("Enrollment $id has EnrollmentType $type, which is not in Settings.json$(if ($provider) { " (ProviderID '$(Format-ITFoundValue $provider)')" }).")
        }
        else {
            $known = $types[$type]
            $expected = Get-ITPropertyValue $known 'providerId'
            if ($null -ne $expected -and $provider -ne [string]$expected) {
                $name = "MDM server '$(Format-ITFoundValue $provider)' (type $type)"
                $Notes.Add("Enrollment $id has EnrollmentType $type with ProviderID '$(Format-ITFoundValue $provider)', not '$expected', so it is not named $($known.show).")
            }
            else {
                $name = [string]$known.show
                $windowsName = [string]$known.windowsName
                $intune = [bool]$known.intune
            }
        }
        $map[$id] = [pscustomobject]@{ Id = $id; Type = $type; ProviderId = $provider; Name = $name; WindowsName = $windowsName; Intune = $intune }
    }
    $map
}

function Get-ITSettingProduct {
    <#
    .SYNOPSIS
        The product group of a settings area, and for an ingested ADMX area its app and category path.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string] $Area, [Parameter(Mandatory)] $Areas)
    $parts = $Area.Split('~')
    if ($parts.Length -lt 2) {
        # PSObject.Properties is looked up without regard to case.
        $product = Get-ITPropertyValue $Areas.areas $Area
        return [pscustomobject]@{ Product = $(if ($product) { [string]$product } else { [string]$Areas.other }); AdmxApp = $null; CategoryPath = $null; Mapped = [bool]$product }
    }
    $app = $parts[0]
    $category = $(if ($parts.Length -gt 2) { ($parts[2..($parts.Length - 1)]) -join '/' })
    $product = $null
    foreach ($rule in $Areas.admx) { if ($app -match $rule.match) { $product = [string]$rule.product; break } }
    if (-not $product) {
        $imported = [regex]::Match($app, $Areas.importedTemplate.match)
        if ($imported.Success -and $imported.Groups['name'].Value) { $product = $Areas.importedTemplate.product -f $imported.Groups['name'].Value }
        else { $product = $Areas.otherAdmx -f $app }
    }
    [pscustomobject]@{ Product = $product; AdmxApp = $app; CategoryPath = $category; Mapped = $true }
}

function Format-ITSettingValue {
    <#
    .SYNOPSIS
        How a setting's value is shown: an ADMX value as Enabled or Disabled with its data elements, a list as its items,
        a UserRights value as its entries with each SID named and a SID without '*' flagged.
    .DESCRIPTION
        An ADMX value is XML from the package: it is parsed with DTDs prohibited (ConvertFrom-ITXml) and only its
        element names and attributes are read. Other XML (for example a LocalUsersAndGroups group configuration) is
        shown as found, Format 'Xml'. Only for an ADMX-backed setting (-Admx) is a value that is not an ADMX value
        Format 'Unrecognised format', with a flag saying what was found. Never dropped.
    .PARAMETER Admx
        The setting is ADMX-backed (it has _ADMXInstanceData, or its area is an ingested ADMX area).
    .OUTPUTS
        An object with Display (text), Format (Plain, Admx, Xml, List, UserRights or Unrecognised format), Items and
        Flags. No value (null) gives Display and Format null; an empty value is Plain.
    #>
    [CmdletBinding()]
    param(
        [AllowNull()] $Value,
        [Parameter(Mandatory)][string] $Area,
        [Parameter(Mandatory)] $Catalog,
        [switch] $Admx
    )
    if ($null -eq $Value) { return [pscustomobject]@{ Display = $null; Format = $null; Items = @(); Flags = @() } }
    $Value = [string]$Value
    $separator = [string][char][int]$Catalog.listSeparator
    $rights = $Catalog.userRights
    if ($Area -eq $rights.area) {
        $flags = New-Object 'System.Collections.Generic.List[string]'
        $items = foreach ($entry in $Value.Split([string[]]@($separator), [System.StringSplitOptions]::RemoveEmptyEntries)) {
            $text = $entry.Trim()
            if ($text.StartsWith($rights.sidPrefix)) {
                $sid = $text.Substring($rights.sidPrefix.Length)
                # An entry that is only the prefix has no SID to look up: it is reported, not read as a known one.
                $known = $null
                if ($sid) { $known = Get-ITPropertyValue $rights.wellKnownSids $sid }
                else { $flags.Add("'$text' has the '$($rights.sidPrefix)' that marks a SID but no SID after it.") }
                [pscustomobject]@{ Entry = $text; Kind = 'SID'; Sid = $sid; Name = $known }
            }
            elseif ($text -match $Catalog.userScopePattern) {
                $flags.Add("'$text' looks like a SID but has no '$($rights.sidPrefix)', so Windows reads it as an account name.")
                [pscustomobject]@{ Entry = $text; Kind = 'SidWithoutPrefix'; Sid = $text; Name = (Get-ITPropertyValue $rights.wellKnownSids $text) }
            }
            else { [pscustomobject]@{ Entry = $text; Kind = 'AccountName'; Sid = $null; Name = $text } }
        }
        $items = @($items)
        $display = ($items | ForEach-Object { if ($_.Kind -eq 'SID' -and $_.Name) { "$($_.Entry) ($($_.Name))" } else { $_.Entry } }) -join '; '
        return [pscustomobject]@{ Display = $display; Format = 'UserRights'; Items = $items; Flags = $flags.ToArray() }
    }
    $trimmed = $Value.TrimStart()
    if ($trimmed.StartsWith('<')) {
        $problem = $null
        $isXml = $false
        try {
            $document = ConvertFrom-ITXml -Text "<v>$Value</v>"
            $isXml = $true
            $state = $null
            $data = New-Object 'System.Collections.Generic.List[object]'
            foreach ($node in $document.DocumentElement.ChildNodes) {
                if ($node.NodeType -ne [System.Xml.XmlNodeType]::Element) { continue }
                if ($node.LocalName -eq 'enabled') { $state = 'Enabled' }
                elseif ($node.LocalName -eq 'disabled') { $state = 'Disabled' }
                elseif ($node.LocalName -eq 'data') {
                    $itemValue = $node.GetAttribute('value')
                    if ($itemValue.Contains($separator)) { $itemValue = $itemValue.Replace($separator, '; ') }
                    $data.Add([pscustomobject]@{ Id = $node.GetAttribute('id'); Value = $itemValue })
                }
                else { throw "element '$($node.LocalName)'" }
            }
            if ($null -eq $state) { throw 'no enabled or disabled element' }
            $display = $state
            if ($data.Count) { $display += ': ' + (($data | ForEach-Object { "$($_.Id) = $($_.Value)" }) -join '; ') }
            return [pscustomobject]@{ Display = $display; Format = 'Admx'; Items = $data.ToArray(); Flags = @() }
        }
        catch { $problem = Get-ITErrorText $_ }
        if ($Admx) { return [pscustomobject]@{ Display = $Value; Format = 'Unrecognised format'; Items = @(); Flags = @("The setting is ADMX-backed but its value is not an ADMX value this module reads ($problem); it is shown as found.") } }
        if ($isXml) { return [pscustomobject]@{ Display = $Value; Format = 'Xml'; Items = @(); Flags = @() } }
    }
    if ($Value.Contains($separator)) {
        $items = [string[]]@($Value.Split([string[]]@($separator), [System.StringSplitOptions]::None))
        return [pscustomobject]@{ Display = ($items -join '; '); Format = 'List'; Items = $items; Flags = @() }
    }
    [pscustomobject]@{ Display = $Value; Format = 'Plain'; Items = @(); Flags = @() }
}
