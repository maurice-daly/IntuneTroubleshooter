function Get-ITLocalIdentityFact {
    <#
    .SYNOPSIS
        What the three identity records of a package collected on the device say: the certificate the device uses for
        Intune, the Windows Hello for Business policy, and the state of a domain join and of a hybrid join.
    .DESCRIPTION
        Reads certificates.json, hello.json and hybrid-join.json with netsetup.log from
        IntuneTroubleshooter-LocalCollection (Local:Certificates, Local:WindowsHello, Local:HybridJoin, Local:NetSetup),
        which New-IntuneDiagnosticPackage writes from 27 December 2026. A package from Intune has none of them: each
        part is then NoEvidence and its Reason says so. What a value means, and the words of the finding, are data:
        Data/Facts/LocalIdentity.json.

        - Certificates (Get-ITLocalIdentityCertificate): the certificate each Intune enrollment names, found by its
          thumbprint among the computer's own certificates, with its dates and state; and how many certificates each
          store holds. One finding: an Intune certificate that had expired when the list was read.
        - Hello (Get-ITLocalIdentityHello): whether Group Policy and MDM set a Windows Hello for Business policy, and
          whether both do, which Microsoft says not to do.
        - HybridJoin (Get-ITLocalIdentityJoin): whether the computer is in a domain, the tenant and the policies set in
          the registry, the tenants whose sign-in details Windows holds, the tasks that join and enroll the device, and the
          result of each join NetSetup.log records. No finding: a failed join is shown with its documented meaning, and
          nothing more is concluded from it. The details of another tenant become the cause of a failed automatic
          enrollment only with the code Microsoft documents for it (Get-ITIdentityEventFinding).

        Only the fields named here are taken over (ADR-0013): no thumbprint, subject, issuer or serial number of a
        certificate, no security identifier, and no line of NetSetup.log, only the time and the result code of a join.
    .PARAMETER Autopilot
        The Autopilot facts, for the tenant dsregcmd says the device is joined to. Without them it is read here.
    .OUTPUTS
        IntuneTroubleshooter.LocalIdentityFacts: Evidence (Read, Partial or NoEvidence), Reason, Certificates, Hello,
        HybridJoin, References, Findings, Problems.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Session, [AllowNull()] $Autopilot)
    $problems = New-Object 'System.Collections.Generic.List[object]'
    $result = [ordered]@{
        PSTypeName = 'IntuneTroubleshooter.LocalIdentityFacts'
        Evidence = 'NoEvidence'; Reason = $null; Certificates = $null; Hello = $null; HybridJoin = $null
        References = $null; Findings = [object[]]@(); Problems = [object[]]@()
    }
    $catalog = $null
    try { $catalog = Get-ITFactCatalog -Name LocalIdentity }
    catch {
        Add-ITFactProblem -List $problems -Area 'LocalIdentity' -Source 'Data/Facts/LocalIdentity.json' -Message (Get-ITErrorText $_)
        $result.Reason = 'The data file about the identity records could not be read.'
        $result.Problems = $problems.ToArray()
        return [pscustomobject]$result
    }
    $result.References = Get-ITPropertyValue $catalog 'references'
    $parts = [ordered]@{
        Certificates = { Get-ITLocalIdentityCertificate -Session $Session -Catalog $catalog -Problems $problems }
        Hello        = { Get-ITLocalIdentityHello -Session $Session -Catalog $catalog -Problems $problems }
        HybridJoin   = { Get-ITLocalIdentityJoin -Session $Session -Catalog $catalog -Problems $problems -Autopilot $Autopilot }
    }
    $labels = @{ Certificates = 'the certificates'; Hello = 'the Windows Hello for Business policy'; HybridJoin = 'the domain join and hybrid join' }
    foreach ($name in @($parts.Keys)) {
        try { $result[$name] = & $parts[$name] }
        catch {
            Add-ITFactProblem -List $problems -Area 'LocalIdentity' -Source $name -Message "The facts about $($labels[$name]) could not be made: $(Get-ITErrorText $_)"
            $result[$name] = [pscustomobject]@{ Evidence = 'NoEvidence'; Reason = "The facts about $($labels[$name]) could not be made."; Source = $null; CapturedUtc = $null }
        }
    }
    $read = @(foreach ($name in $parts.Keys) { [string](Get-ITPropertyValue $result[$name] 'Evidence') })
    $result.Evidence = $(if (@($read | Where-Object { $_ -ne 'Read' }).Count -eq 0) { 'Read' } elseif (@($read | Where-Object { $_ -ne 'NoEvidence' }).Count) { 'Partial' } else { 'NoEvidence' })
    if ($result.Evidence -ne 'Read') {
        $missing = @(foreach ($name in $parts.Keys) { if ([string](Get-ITPropertyValue $result[$name] 'Evidence') -ne 'Read') { $labels[$name] } })
        $result.Reason = $(if ($result.Evidence -eq 'NoEvidence') { [string](Get-ITPropertyValue $result.Certificates 'Reason') } else { "Not read, or read only in part: $($missing -join ', ')." })
    }
    try { $result.Findings = [object[]]@(ConvertTo-ITCertificateFinding -Certificates $result.Certificates -Catalog $catalog) }
    catch { Add-ITFactProblem -List $problems -Area 'LocalIdentity' -Source 'Certificates' -Message "The findings could not be made: $(Get-ITErrorText $_)" }
    $result.Problems = $problems.ToArray()
    [pscustomobject]$result
}

function Get-ITRecordList {
    <#
    .SYNOPSIS
        The items of a list in a record written on the device, one by one: nothing for null. Windows PowerShell 5.1 can
        write a list as an object with value and Count (Get-ITJsonArray).
    #>
    [CmdletBinding()]
    param([AllowNull()] $Value)
    $list = Get-ITJsonArray $Value
    if ($null -eq $list) { return }
    foreach ($item in $list) { $item }
}

function Get-ITRecordValue {
    <#
    .SYNOPSIS
        A value of a record written on the device, where an empty object counts as no value: Windows PowerShell 5.1 writes
        a value that was never set as {} (records written on 27 December 2026 have that for a task that never ran).
    #>
    [CmdletBinding()]
    param([AllowNull()] $InputObject, [Parameter(Mandatory)][string] $Name)
    $value = Get-ITPropertyValue $InputObject $Name
    if ($value -is [System.Management.Automation.PSCustomObject] -and @($value.PSObject.Properties).Count -eq 0) { return $null }
    $value
}

function Read-ITLocalIdentityRecord {
    <#
    .SYNOPSIS
        One of the identity records of the local collection: its document, or why there is none.
    .DESCRIPTION
        State is Read, Absent (the package does not hold the file) or Unreadable (it holds it, but it could not be read
        or has a layout this module version does not read). Reason is a sentence for the report. A file that could not
        be read is a problem of the area; a file that is not there is not.
    .PARAMETER Recorded
        The property of the local collection record (Session.LocalCollection) that says whether the file was written.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] $Session,
        [Parameter(Mandatory)][string] $Name,
        [Parameter(Mandatory)][string] $File,
        [Parameter(Mandatory)][string] $What,
        [Parameter(Mandatory)][string] $Recorded,
        [Parameter(Mandatory)][AllowEmptyCollection()] $Problems
    )
    $path = "$($script:ITLocalRecordFolder)/$File"
    $made = { param([string] $State, $Document, [string] $Reason) [pscustomobject]@{ State = $State; Document = $Document; Reason = $Reason; Source = $(if ($State -ne 'Absent') { $path }); CapturedUtc = $(if ($null -ne $Document) { ConvertTo-ITUtcValue (Get-ITPropertyValue $Document 'capturedUtc') }) } }
    $document = $null
    $errors = @()
    $present = $false
    try {
        $status = @(Get-ITSourceStatus -Session $Session -Name $Name)[0]
        $present = [bool]$status.Present
        if ($present) {
            $document = Get-ITSourceData -Session $Session -Name $Name
            $status = @(Get-ITSourceStatus -Session $Session -Name $Name)[0]
            $errors = @(Get-ITPropertyList $status 'Errors')
        }
    }
    catch { $errors = @(Get-ITErrorText $_); $present = $true }
    foreach ($text in $errors) { Add-ITFactProblem -List $Problems -Area 'LocalIdentity' -Source $Name -Message ([string]$text) }
    if (-not $present) {
        $local = $(if ($Session.PSObject.Properties['LocalCollection']) { $Session.LocalCollection })
        $said = [string](Get-ITPropertyValue $local $Recorded)
        if ($said) { return & $made 'Absent' $null "The package does not hold $What. The local collection recorded: $said" }
        return & $made 'Absent' $null "The package does not hold ${What}: Intune does not collect it. Packages collected with New-IntuneDiagnosticPackage do."
    }
    if ($document -isnot [System.Management.Automation.PSCustomObject]) { return & $made 'Unreadable' $null "$File could not be read, so $What is not known." }
    $schema = Get-ITPropertyValue $document 'schemaVersion'
    if ($schema -ne 1) {
        Add-ITFactProblem -List $Problems -Area 'LocalIdentity' -Source $Name -Message "$File has schemaVersion '$(Format-ITFoundValue $schema)', which this version of the module does not read." -Kind Unrecognised
        return & $made 'Unreadable' $null "$File has a layout this version of the module does not read, so $What is not known."
    }
    & $made 'Read' $document $null
}

function Get-ITLocalIdentityCertificate {
    <#
    .SYNOPSIS
        The certificate each Intune enrollment names, with its dates and state, and how many certificates each store holds.
    .DESCRIPTION
        An enrollment under HKLM\SOFTWARE\Microsoft\Enrollments names its certificate by thumbprint in DMPCertThumbPrint
        (Observed, not documented). The certificate is looked for among the computer's own certificates in
        certificates.json. Its State is Valid, ExpiresSoon (within the days of the data file), Expired, NotYetValid,
        NotFound (the list was read in full and does not hold it) or NotKnown (Detail says why). The dates are compared
        with the time the list was read on the device, so a wrong device clock shows as it did there.

        The thumbprint is used for the match only and is not part of the result.
    .OUTPUTS
        Evidence, Reason, Source, CapturedUtc, Management (Provider, Label, State, NotBeforeUtc, NotAfterUtc, DaysLeft,
        HasPrivateKey, Detail, Mark), ManagementDetail (why Management is empty), Stores (Id, Label, Count, Expired,
        Truncated, Error), SoonDays.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Session, [Parameter(Mandatory)] $Catalog, [Parameter(Mandatory)][AllowEmptyCollection()] $Problems)
    $settings = $Catalog.certificates
    $record = Read-ITLocalIdentityRecord -Session $Session -Name 'Local:Certificates' -File 'certificates.json' -What "the list of the computer's certificates" -Recorded 'Certificates' -Problems $Problems
    $result = [ordered]@{
        Evidence = 'NoEvidence'; Reason = $record.Reason; Source = $record.Source; CapturedUtc = $record.CapturedUtc
        Management = [object[]]@(); ManagementDetail = $null; Stores = [object[]]@(); SoonDays = [int]$settings.expiresSoonDays
    }
    if ($record.State -ne 'Read') { return [pscustomobject]$result }
    $captured = $record.CapturedUtc
    if ($null -eq $captured) { Add-ITFactProblem -List $Problems -Area 'LocalIdentity' -Source 'Local:Certificates' -Message "capturedUtc '$(Format-ITFoundValue (Get-ITPropertyValue $record.Document 'capturedUtc'))' is not a time, so no certificate can be said to be valid or expired." -Kind Unrecognised }
    $found = Get-ITPropertyValue $record.Document 'stores'
    $own = @{}
    $ownComplete = $false
    $notRead = 0
    $result.Stores = [object[]]@(foreach ($entry in $settings.stores) {
            $id = [string]$entry.id
            $store = Get-ITPropertyValue $found $id
            $row = [ordered]@{ Id = $id; Label = [string]$entry.label; Count = $null; Expired = $null; Truncated = $false; Error = $null }
            if ($store -isnot [System.Management.Automation.PSCustomObject]) { $row.Error = 'The record has nothing about this store.'; $notRead++; [pscustomobject]$row; continue }
            $message = Get-ITRecordValue $store 'error'
            if ($null -ne $message) {
                $row.Error = Format-ITFoundValue $message 300
                $notRead++
                Add-ITFactProblem -List $Problems -Area 'LocalIdentity' -Source $record.Source -Message "On the device, the certificate store $id could not be read: $($row.Error)"
                [pscustomobject]$row
                continue
            }
            $items = @(Get-ITRecordList (Get-ITPropertyValue $store 'items') | Where-Object { $_ -is [System.Management.Automation.PSCustomObject] })
            $row.Count = $items.Count
            $row.Truncated = (Get-ITPropertyValue $store 'truncated') -eq $true
            if ($null -ne $captured) { $row.Expired = @($items | Where-Object { $end = ConvertTo-ITUtcValue (Get-ITPropertyValue $_ 'notAfterUtc'); $null -ne $end -and $end -lt $captured }).Count }
            if ($id -eq [string]$settings.store) {
                $ownComplete = -not $row.Truncated
                foreach ($item in $items) { $print = ([string](Get-ITPropertyValue $item 'thumbprint')).Trim().ToUpperInvariant(); if ($print) { $own[$print] = $item } }
            }
            [pscustomobject]$row
        })
    $result.Evidence = $(if ($notRead -eq 0) { 'Read' } elseif ($notRead -lt $result.Stores.Count) { 'Partial' } else { 'NoEvidence' })
    if ($notRead) { $result.Reason = "Not read on the device: $(@($result.Stores | Where-Object { $null -ne $_.Error } | ForEach-Object { $_.Label }) -join ', ')." }
    $ownRow = @($result.Stores | Where-Object { $_.Id -eq [string]$settings.store })[0]
    $ownRead = $null -ne $ownRow -and $null -eq $ownRow.Error

    # The enrollments in Intune, and the certificate each names.
    $named = @()
    try {
        $device = Get-ITFactCatalog -Name Device
        $types = @((Get-ITFactCatalog -Name Settings).enrollmentTypes | Where-Object { $_.intune -eq $true -and $_.providerId })
        $export = Find-ITFactSourceName -Session $Session -Pattern $device.registry.enrollments.source
        if (-not $export) { $result.ManagementDetail = 'The package has no export of the Enrollments registry key, so which certificate the device uses for Intune is not known.' }
        else {
            $registry = Get-ITSourceData -Session $Session -Name $export
            if ($null -eq $registry) { $result.ManagementDetail = 'The export of the Enrollments registry key could not be read, so which certificate the device uses for Intune is not known.' }
            else {
                $root = ConvertTo-ITRegistryPath -Path $device.registry.enrollments.key
                foreach ($key in @(Get-ITRegistryKey -Registry $registry -Path $root -Recurse)) {
                    $relative = $key.Path.Substring([Math]::Min($key.Path.Length, $root.Length)).TrimStart('\')
                    $value = $null
                    if (-not $relative -or $relative.Contains('\') -or -not $key.Values.TryGetValue($device.registry.enrollments.providerId, [ref] $value)) { continue }
                    $provider = "$($value.Data)".Trim()
                    $type = @($types | Where-Object { [string]$_.providerId -eq $provider })
                    if ($type.Count -eq 0 -or @($named | Where-Object { $_.Provider -eq $provider }).Count) { continue }
                    $print = $null
                    $thumb = $(if ($key.Values.TryGetValue([string]$settings.thumbprintValue, [ref] $print)) { "$($print.Data)".Trim().ToUpperInvariant() })
                    $named += [pscustomobject]@{ Provider = $provider; Label = [string]$type[0].show; Thumbprint = $thumb }
                }
                if ($named.Count -eq 0) { $result.ManagementDetail = 'The Enrollments registry key holds no enrollment in Intune, so there is no Intune certificate to look for.' }
            }
        }
    }
    catch {
        Add-ITFactProblem -List $Problems -Area 'LocalIdentity' -Source 'Enrollments' -Message (Get-ITErrorText $_)
        $result.ManagementDetail = 'The enrollments could not be read, so which certificate the device uses for Intune is not known.'
    }
    $result.Management = [object[]]@(foreach ($entry in $named) {
            $row = [ordered]@{ Provider = $entry.Provider; Label = $entry.Label; State = 'NotKnown'; NotBeforeUtc = $null; NotAfterUtc = $null; DaysLeft = $null; HasPrivateKey = $null; Detail = $null; Mark = 'Observed' }
            if (-not $entry.Thumbprint) { $row.Detail = "The enrollment does not name a certificate (no value $($settings.thumbprintValue))." }
            elseif (-not $ownRead) { $row.Detail = "The computer's own certificates could not be read on the device." }
            elseif (-not $own.ContainsKey($entry.Thumbprint)) {
                if ($ownComplete) { $row.State = 'NotFound'; $row.Detail = "The certificate the enrollment names is not among the computer's own certificates." }
                else { $row.Detail = "The list of the computer's own certificates was cut short, and the certificate the enrollment names is not in the part that was read." }
            }
            else {
                $item = $own[$entry.Thumbprint]
                $row.NotBeforeUtc = ConvertTo-ITUtcValue (Get-ITPropertyValue $item 'notBeforeUtc')
                $row.NotAfterUtc = ConvertTo-ITUtcValue (Get-ITPropertyValue $item 'notAfterUtc')
                $key = Get-ITPropertyValue $item 'hasPrivateKey'
                if ($key -is [bool]) { $row.HasPrivateKey = $key }
                if ($null -eq $row.NotAfterUtc -or $null -eq $captured) { $row.Detail = 'The dates of the certificate could not be read.' }
                else {
                    $row.DaysLeft = [int][Math]::Floor(($row.NotAfterUtc - $captured).TotalDays)
                    $row.State = $(if ($row.NotAfterUtc -lt $captured) { 'Expired' } elseif ($null -ne $row.NotBeforeUtc -and $row.NotBeforeUtc -gt $captured) { 'NotYetValid' } elseif ($row.DaysLeft -lt $result.SoonDays) { 'ExpiresSoon' } else { 'Valid' })
                }
            }
            [pscustomobject]$row
        })
    [pscustomobject]$result
}

function ConvertTo-ITCertificateFinding {
    <#
    .SYNOPSIS
        The fact findings about certificates: one for each Intune certificate that had expired when the list was read.
        InstanceKey is 'certificate|<provider>'.
    #>
    [CmdletBinding()]
    param([AllowNull()] $Certificates, [Parameter(Mandatory)] $Catalog)
    $rule = $Catalog.findings.expired
    foreach ($entry in @(Get-ITPropertyList $Certificates 'Management')) {
        if ($entry.State -ne 'Expired') { continue }
        $end = $entry.NotAfterUtc.ToString('d MMMM yyyy', [System.Globalization.CultureInfo]::InvariantCulture)
        $read = $Certificates.CapturedUtc.ToString('d MMMM yyyy', [System.Globalization.CultureInfo]::InvariantCulture)
        [pscustomobject]@{
            PSTypeName      = 'IntuneTroubleshooter.FactFinding'
            Id              = [string]$rule.id
            Category        = 'Certificates'
            Title           = "The certificate this device uses for $($entry.Label) expired on $end"
            Severity        = [string]$rule.severity
            Confidence      = [string]$rule.confidence
            Summary         = "The certificate this device uses to sign in to $($entry.Label) was valid until $end, and the device was read on $read. With an expired certificate the device cannot check in, so it gets no new policies or apps. Windows does not renew a certificate that has already expired."
            Cause           = [string]$rule.cause
            CauseConfidence = [string]$rule.causeConfidence
            Mark            = 'Documented'
            Recommendations = [string[]]@($rule.recommendations | Where-Object { $_ })
            References      = @(foreach ($name in $rule.references) { $reference = Get-ITPropertyValue $Catalog.references $name; if ($null -ne $reference) { [pscustomobject]@{ title = [string]$reference.title; url = [string]$reference.url } } })
            Evidence        = @(New-ITAutopilotEvidence -SourceFile $Certificates.Source -Record $null -Excerpt "The certificate named by the enrollment '$($entry.Provider)': valid until $($entry.NotAfterUtc.ToString('yyyy-MM-dd HH:mm', [System.Globalization.CultureInfo]::InvariantCulture)) UTC; the list was read at $($Certificates.CapturedUtc.ToString('yyyy-MM-dd HH:mm', [System.Globalization.CultureInfo]::InvariantCulture)) UTC.")
            Setting         = $null
            InstanceKey     = "certificate|$($entry.Provider)"
            Subject         = "$($entry.Label) certificate"
            Problem         = New-ITFindingProblem ([string]$rule.title) ([string]$rule.many)
            ErrorCode       = $null
        }
    }
}

function Get-ITLocalIdentityRegistryPart {
    <#
    .SYNOPSIS
        One registry key of a record (Get-ITLocalRegistryPart on the device): State Set (it holds a named value),
        NotSet or NotRead, and its values as a list of key, name and data.
    .DESCRIPTION
        unreadable is the number of values the device could not read. When it is not a number, whether the key was read
        in full is not known: Detail says so, and with -Problems it is a problem of the record (-Source), with what was
        found.
    #>
    [CmdletBinding()]
    param([AllowNull()] $Part, [AllowNull()] $Problems, [AllowNull()][string] $Source)
    if ($Part -isnot [System.Management.Automation.PSCustomObject]) { return [pscustomobject]@{ State = 'NotRead'; Detail = 'The record has nothing about this key.'; Values = [object[]]@() } }
    $message = Get-ITRecordValue $Part 'error'
    if ($null -ne $message) { return [pscustomobject]@{ State = 'NotRead'; Detail = (Format-ITFoundValue $message 300); Values = [object[]]@() } }
    # The default value of a key that Windows made empty is not a setting.
    $values = [object[]]@(Get-ITRecordList (Get-ITPropertyValue $Part 'values') | Where-Object { $_ -is [System.Management.Automation.PSCustomObject] -and [string](Get-ITPropertyValue $_ 'name') })
    $unreadable = Get-ITPropertyValue $Part 'unreadable'
    $counted = $unreadable -is [int] -or $unreadable -is [long]
    $partial = (Get-ITPropertyValue $Part 'truncated') -eq $true -or ($counted -and $unreadable -gt 0)
    $detail = $(if ($partial) { 'The key was read only in part.' })
    if ($null -ne $unreadable -and -not $counted) {
        if (-not $partial) { $detail = 'Whether the key was read in full is not known: the record''s number of values that could not be read is not a number.' }
        if ($null -ne $Problems) { Add-ITFactProblem -List $Problems -Area 'LocalIdentity' -Source $Source -Kind Unrecognised -Message "unreadable '$(Format-ITFoundValue $unreadable)' of the key '$(Format-ITFoundValue (Get-ITPropertyValue $Part 'path'))' is not a number, so whether the key was read in full is not known." }
    }
    [pscustomobject]@{ State = $(if ($values.Count) { 'Set' } else { 'NotSet' }); Detail = $detail; Values = $values }
}

function Get-ITLocalIdentityHello {
    <#
    .SYNOPSIS
        Whether Group Policy and MDM each set a Windows Hello for Business policy, and whether both do.
    .DESCRIPTION
        Microsoft: Windows Hello for Business is configured by Group Policy or by the CSP, not both; when both are set, the
        conflicting CSP settings are not applied until the Group Policy settings are cleared. So Both is a warning in the
        report, not a finding: the record does not show which settings conflict in effect for a user.

        Use is the documented value that turns Windows Hello for Business on or off: Enabled for Group Policy,
        UsePassportForWork under <tenant>\Device\Policies for MDM. UserUse is the same for the users' policies of MDM: true
        or false when every user's value agrees, else null. No security identifier is taken over, only the number of users.
    .OUTPUTS
        Evidence, Reason, Source, CapturedUtc, GroupPolicy and Mdm (Label, State, Detail, Settings, Use), Mdm.Users and
        Mdm.UserUse, Both.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Session, [Parameter(Mandatory)] $Catalog, [Parameter(Mandatory)][AllowEmptyCollection()] $Problems)
    $settings = $Catalog.hello
    $record = Read-ITLocalIdentityRecord -Session $Session -Name 'Local:WindowsHello' -File 'hello.json' -What 'the Windows Hello for Business policy keys' -Recorded 'WindowsHello' -Problems $Problems
    $result = [ordered]@{ Evidence = 'NoEvidence'; Reason = $record.Reason; Source = $record.Source; CapturedUtc = $record.CapturedUtc; GroupPolicy = $null; Mdm = $null; Both = $null }
    if ($record.State -ne 'Read') { return [pscustomobject]$result }
    $policy = Get-ITPropertyValue $record.Document 'policy'
    $isOn = { param($Value) $data = Get-ITPropertyValue $Value 'data'; if ($data -is [int] -or $data -is [long]) { [long]$data -ne 0 } }

    $part = Get-ITLocalIdentityRegistryPart -Part (Get-ITPropertyValue $policy 'groupPolicy') -Problems $Problems -Source $record.Source
    $use = @($part.Values | Where-Object { [string](Get-ITPropertyValue $_ 'key') -eq [string]$settings.groupPolicy.useKey -and [string](Get-ITPropertyValue $_ 'name') -eq [string]$settings.groupPolicy.use })
    $result.GroupPolicy = [pscustomobject]@{ Label = [string]$settings.groupPolicy.label; State = $part.State; Detail = $part.Detail; Settings = $part.Values.Count; Use = $(if ($use.Count) { & $isOn $use[0] }) }

    $part = Get-ITLocalIdentityRegistryPart -Part (Get-ITPropertyValue $policy 'mdm') -Problems $Problems -Source $record.Source
    $values = @($part.Values | Where-Object { [string](Get-ITPropertyValue $_ 'key') -match [string]$settings.mdm.policyKey })
    $device = @($values | Where-Object { [string](Get-ITPropertyValue $_ 'key') -match [string]$settings.mdm.deviceKey -and [string](Get-ITPropertyValue $_ 'name') -eq [string]$settings.mdm.use })
    $users = @($values | Where-Object { [string](Get-ITPropertyValue $_ 'key') -match [string]$settings.mdm.userKey } | ForEach-Object { [string](Get-ITPropertyValue $_ 'key') } | Sort-Object -Unique)
    $userUse = @($values | Where-Object { [string](Get-ITPropertyValue $_ 'key') -match [string]$settings.mdm.userKey -and [string](Get-ITPropertyValue $_ 'name') -eq [string]$settings.mdm.use } | ForEach-Object { & $isOn $_ } | Sort-Object -Unique)
    $result.Mdm = [pscustomobject]@{
        Label = [string]$settings.mdm.label; State = $(if ($part.State -eq 'Set' -and $values.Count -eq 0) { 'NotSet' } else { $part.State }); Detail = $part.Detail; Settings = $values.Count
        Use = $(if ($device.Count) { & $isOn $device[0] }); Users = $users.Count; UserUse = $(if ($userUse.Count -eq 1) { $userUse[0] })
    }
    foreach ($name in 'GroupPolicy', 'Mdm') { if ($result[$name].State -eq 'NotRead') { Add-ITFactProblem -List $Problems -Area 'LocalIdentity' -Source $record.Source -Message "On the device, the Windows Hello for Business policy of $($result[$name].Label) could not be read: $($result[$name].Detail)" } }
    $states = @($result.GroupPolicy.State; $result.Mdm.State)
    $result.Evidence = $(if ($states -notcontains 'NotRead') { 'Read' } elseif (@($states | Where-Object { $_ -ne 'NotRead' }).Count) { 'Partial' } else { 'NoEvidence' })
    if ($result.Evidence -ne 'Read') { $result.Reason = "Not read on the device: the policy of $(@('GroupPolicy', 'Mdm' | Where-Object { $result[$_].State -eq 'NotRead' } | ForEach-Object { $result[$_].Label }) -join ' and ')." }
    if ($states -notcontains 'NotRead') { $result.Both = ($result.GroupPolicy.State -eq 'Set' -and $result.Mdm.State -eq 'Set') }
    [pscustomobject]$result
}

function Get-ITNetSetupJoin {
    <#
    .SYNOPSIS
        The joins NetSetup.log records: for each, its time, whether it was to a domain or a workgroup, and its result code.
    .DESCRIPTION
        A join starts with a line that holds only NetpDoDomainJoin and ends with 'NetpDoDomainJoin: status: 0x...'
        (Microsoft's troubleshooting pages show both). Kind is Domain when a NetpJoinDomain line is between them, Workgroup
        for NetpJoinWorkgroup, else NotKnown: a join that fails while the domain name is checked reaches neither. A join
        without an end has Code null. The times are as logged, in the local time of the device at that moment, without
        a time zone: Time is that text as yyyy-MM-dd HH:mm:ss and never a UTC time.

        Nothing else of a line is taken over: the log names the domain, its controllers and accounts (ADR-0013).
    .OUTPUTS
        Objects with Time, Kind, Code (as 0x and lower-case digits), Succeeded, Text and Reference, in the order logged.
    #>
    [CmdletBinding()]
    param([AllowNull()][string] $Text, [Parameter(Mandatory)] $Settings, [AllowNull()] $References)
    if (-not $Text) { return }
    $stamp = {
        param([string] $Value)
        $parsed = [datetime]::MinValue
        if ([datetime]::TryParseExact($Value, 'MM/dd/yyyy HH:mm:ss', [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::None, [ref] $parsed)) { $parsed.ToString('yyyy-MM-dd HH:mm:ss', [System.Globalization.CultureInfo]::InvariantCulture) }
    }
    $codes = @{}
    foreach ($entry in $Settings.codes) { $codes[[string]$entry.code] = $entry }
    $open = $null
    $close = {
        param($Join, $Code)
        $short = $null
        if ($null -ne $Code) {
            # More digits than a 64-bit number holds is no result code of Windows: it is kept as found (TryParse, so it is
            # not an error that ends the reading of the log), and no entry of the data file matches it.
            $number = [uint64]0
            $short = $(if ([uint64]::TryParse($Code.Substring(2), [System.Globalization.NumberStyles]::AllowHexSpecifier, [System.Globalization.CultureInfo]::InvariantCulture, [ref] $number)) { '0x{0:x}' -f $number } else { Format-ITFoundValue $Code.ToLowerInvariant() 40 })
        }
        $known = $(if ($null -ne $short) { $codes[$short] })
        $reference = $(if ($null -ne $known -and $known.reference) { Get-ITPropertyValue $References ([string]$known.reference) })
        [pscustomobject]@{
            Time = $Join.Time; Kind = $Join.Kind; Code = $short; Succeeded = $(if ($null -ne $short) { $short -eq '0x0' })
            Text = $(if ($null -ne $known) { [string]$known.text })
            Reference = $(if ($null -ne $reference) { [pscustomobject]@{ title = [string]$reference.title; url = [string]$reference.url } })
        }
    }
    foreach ($line in ($Text -split "`r?`n")) {
        $line = $line.TrimStart([char]0xFEFF)
        if ($line -match $Settings.start) {
            if ($null -ne $open) { & $close $open $null }
            $open = @{ Time = (& $stamp $Matches['time']); Kind = 'NotKnown' }
            continue
        }
        if ($null -eq $open) { continue }
        if ($line -match $Settings.end) { & $close $open $Matches['code']; $open = $null; continue }
        if ($open.Kind -eq 'NotKnown') { if ($line -match $Settings.domain) { $open.Kind = 'Domain' } elseif ($line -match $Settings.workgroup) { $open.Kind = 'Workgroup' } }
    }
    if ($null -ne $open) { & $close $open $null }
}

function Get-ITLocalIdentityTenant {
    <#
    .SYNOPSIS
        The ID of the tenant dsregcmd /status says the device is joined to, or nothing.
    .DESCRIPTION
        From the Autopilot facts, else with the same reader. What cannot be read there is a problem the identity facts report
        already (Get-ITIdentityJoin), so it is not reported a second time.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Session, [AllowNull()] $Autopilot)
    $part = Get-ITPropertyValue $Autopilot 'Joined'
    if ($null -eq $part) {
        try { $part = Get-ITJoinedTenantFact -Session $Session -Catalog (Get-ITFactCatalog -Name Autopilot) -Problems (New-Object 'System.Collections.Generic.List[object]') }
        catch { Write-Verbose "The joined tenant could not be read: $(Get-ITErrorText $_)" }
    }
    $joined = Get-ITPropertyValue $part 'AzureAdJoined'
    $tenant = Get-ITPropertyValue $part 'TenantId'
    if ((Get-ITPropertyValue $joined 'Value') -eq $true -and [string](Get-ITPropertyValue $tenant 'Status') -eq 'Found') { [string]$tenant.Value }
}

function Get-ITEarlierTenant {
    <#
    .SYNOPSIS
        The tenants whose sign-in details Windows holds (CloudDomainJoin\TenantInfo), beside the tenant this device belongs to.
    .DESCRIPTION
        Microsoft says that a device that did not leave a tenant correctly keeps that tenant's ID and sign-in addresses in this
        key, and that automatic enrollment then fails with 0x8018002b. The tenant the device belongs to is the one set in the
        registry for the join when there is one, else the one dsregcmd /status names. The first is preferred, because
        Microsoft's page says that dsregcmd itself then shows the wrong tenant.

        State: None (no tenant in the key), Match (only the device's own), Other (at least one other tenant, or a sign-in
        address that names one), CannotTell (the device's own tenant is not known), NotRead or NotRecorded. That Windows
        never leaves a second tenant behind on a healthy device is not something Microsoft says, so Other is a fact and not a
        fault by itself.
    .OUTPUTS
        State, Detail, Expected (the device's own tenant), ExpectedFrom (Registry or Dsregcmd), Items (TenantId, Relation: Own,
        Other or CannotTell, and AddressTenant: another tenant its sign-in addresses name) and Reference.
    #>
    [CmdletBinding()]
    param([AllowNull()] $Part, [AllowEmptyCollection()][object[]] $Keys = @(), [AllowNull()][string] $Joined, [AllowNull()][string] $Target, [Parameter(Mandatory)] $Catalog)
    $settings = $Catalog.hybridJoin.earlierTenant
    $form = '[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}'
    $reference = Get-ITPropertyValue $Catalog.references ([string]$settings.reference)
    $expected = $(if ($Target -match "^$form$") { $Target } elseif ($Joined -match "^$form$") { $Joined })
    $result = [pscustomobject]@{
        State = 'NotRecorded'; Detail = [string]$settings.missing; Expected = $expected
        ExpectedFrom = $(if ($null -eq $expected) { $null } elseif ($Target -match "^$form$") { 'Registry' } else { 'Dsregcmd' })
        Items = [object[]]@(); Reference = $(if ($null -ne $reference) { [pscustomobject]@{ title = [string]$reference.title; url = [string]$reference.url } })
    }
    if ($null -eq $Part) { return $result }
    $result.Detail = $Part.Detail
    if ($Part.State -eq 'NotRead') { $result.State = 'NotRead'; return $result }
    $ids = @(@($Keys | ForEach-Object { [string]$_ }) + @($Part.Values | ForEach-Object { [string](Get-ITPropertyValue $_ 'key') }) | Where-Object { $_ -match "^$form$" } | ForEach-Object { $_.ToLowerInvariant() } | Select-Object -Unique)
    $result.Items = [object[]]@(foreach ($id in $ids) {
            $relation = $(if ($null -eq $expected) { 'CannotTell' } elseif ($id -eq $expected) { 'Own' } else { 'Other' })
            $address = $null
            foreach ($value in $Part.Values) {
                if ([string](Get-ITPropertyValue $value 'key') -ne $id -or @($settings.addresses) -notcontains [string](Get-ITPropertyValue $value 'name')) { continue }
                if ([string](Get-ITPropertyValue $value 'data') -match "^https://[^/]+/($form)(/|$)" -and $Matches[1] -ne $id) { $address = $Matches[1].ToLowerInvariant() }
            }
            [pscustomobject]@{ TenantId = $id; Relation = $relation; AddressTenant = $address }
        })
    $wrong = @($result.Items | Where-Object { $_.Relation -eq 'Other' -or ($_.Relation -eq 'Own' -and $null -ne $_.AddressTenant) }).Count
    $result.State = $(if ($result.Items.Count -eq 0) { 'None' } elseif ($wrong) { 'Other' } elseif ($null -eq $expected) { 'CannotTell' } else { 'Match' })
    $result
}

function Get-ITLocalIdentityJoin {
    <#
    .SYNOPSIS
        The state of a domain join and of a hybrid join, as read on the device: the computer's domain, the tenant and the
        policies set in the registry, the tasks that join and enroll the device, and the joins in NetSetup.log.
    .DESCRIPTION
        - Computer: whether Windows says the computer is part of a domain, and the domain's name.
        - Registry: for each key of the data file, whether it holds a value. The tenant key gives TenantId and TenantName
          (Microsoft's targeted deployment of hybrid join). RegistrationBlocked is BlockAADWorkplaceJoin.
        - EarlierTenants: the tenants whose sign-in details Windows holds (Get-ITEarlierTenant).
        - Tasks: the tasks under \Microsoft\Windows\Workplace Join\ and the enrollment tasks under EnterpriseMgmt, each
          with its state and last result. The name of an enrollment task holds an enrollment ID and is not taken over.
        - NetSetup: the joins NetSetup.log records (Get-ITNetSetupJoin), the newest first, at most ten.
    .OUTPUTS
        Evidence, Reason, Source, CapturedUtc, Computer, Registry, Tenant, RegistrationBlocked, EarlierTenants, Tasks,
        NetSetup.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Session, [Parameter(Mandatory)] $Catalog, [Parameter(Mandatory)][AllowEmptyCollection()] $Problems, [AllowNull()] $Autopilot)
    $settings = $Catalog.hybridJoin
    $record = Read-ITLocalIdentityRecord -Session $Session -Name 'Local:HybridJoin' -File 'hybrid-join.json' -What 'the state of the domain join and hybrid join' -Recorded 'HybridJoin' -Problems $Problems
    $result = [ordered]@{
        Evidence = 'NoEvidence'; Reason = $record.Reason; Source = $record.Source; CapturedUtc = $record.CapturedUtc
        Computer = $null; Registry = [object[]]@(); Tenant = $null; RegistrationBlocked = $null; EarlierTenants = $null; Tasks = $null; NetSetup = $null
    }
    if ($record.State -ne 'Read') { return [pscustomobject]$result }
    $document = $record.Document
    $notRead = New-Object 'System.Collections.Generic.List[string]'
    $failed = {
        param([string] $Label, [string] $Message)
        $notRead.Add($Label)
        Add-ITFactProblem -List $Problems -Area 'LocalIdentity' -Source $record.Source -Message "On the device, $Label could not be read: $Message"
    }

    $computer = Get-ITPropertyValue $document 'computer'
    $message = Get-ITRecordValue $computer 'error'
    $joined = Get-ITPropertyValue $computer 'partOfDomain'
    if ($null -ne $message -or $joined -isnot [bool]) {
        $detail = $(if ($null -ne $message) { Format-ITFoundValue $message 300 } else { 'The record does not say whether the computer is part of a domain.' })
        & $failed 'the computer''s domain' $detail
        $result.Computer = [pscustomobject]@{ Joined = $null; Domain = $null; Detail = $detail }
    }
    else { $result.Computer = [pscustomobject]@{ Joined = $joined; Domain = $(if ($joined) { Format-ITFoundValue (Get-ITPropertyValue $computer 'domain') 120 }); Detail = $null } }

    $byPath = @{}
    foreach ($part in @(Get-ITRecordList (Get-ITPropertyValue $document 'registry'))) { $path = [string](Get-ITPropertyValue $part 'path'); if ($path) { $byPath[$path.ToUpperInvariant()] = $part } }
    $read = @{}
    $result.Registry = [object[]]@(foreach ($entry in $settings.registry) {
            $part = Get-ITLocalIdentityRegistryPart -Part $byPath[([string]$entry.path).ToUpperInvariant()] -Problems $Problems -Source $record.Source
            $read[[string]$entry.id] = $part
            if ($part.State -eq 'NotRead') { & $failed ([string]$entry.label).ToLowerInvariant() $part.Detail }
            $reference = Get-ITPropertyValue $Catalog.references ([string]$entry.reference)
            [pscustomobject]@{
                Id = [string]$entry.id; Label = [string]$entry.label; Path = [string]$entry.path; State = $part.State; Detail = $part.Detail; Settings = $part.Values.Count; Mark = [string]$entry.mark
                Reference = $(if ($null -ne $reference) { [pscustomobject]@{ title = [string]$reference.title; url = [string]$reference.url } })
            }
        })
    $valueOf = { param($Part, [string] $Name) $found = @($Part.Values | Where-Object { [string](Get-ITPropertyValue $_ 'key') -eq '' -and [string](Get-ITPropertyValue $_ 'name') -eq $Name }); if ($found.Count) { Get-ITPropertyValue $found[0] 'data' } }
    $tenant = $read['tenant']
    if ($null -ne $tenant -and $tenant.State -eq 'Set') {
        $result.Tenant = [pscustomobject]@{ TenantId = Format-ITFoundValue (& $valueOf $tenant ([string]$settings.tenantId)) 80; TenantName = Format-ITFoundValue (& $valueOf $tenant ([string]$settings.tenantName)) 120 }
    }
    $block = $read['workplaceJoin']
    if ($null -ne $block -and $block.State -ne 'NotRead') {
        $data = & $valueOf $block ([string]$settings.blockValue)
        $result.RegistrationBlocked = $(if ($data -is [int] -or $data -is [long]) { [long]$data -ne 0 } else { $false })
    }

    # A record made before 30 December 2026 has nothing about these tenants: that is not a failure to read them.
    $found = Get-ITPropertyValue $document 'tenantInfo'
    $part = $(if ($null -ne $found) { Get-ITLocalIdentityRegistryPart -Part $found -Problems $Problems -Source $record.Source })
    if ($null -ne $part -and $part.State -eq 'NotRead') { & $failed 'the tenants whose sign-in details Windows holds' $part.Detail }
    $result.EarlierTenants = Get-ITEarlierTenant -Part $part -Keys @(Get-ITRecordList (Get-ITPropertyValue $found 'keys')) -Joined (Get-ITLocalIdentityTenant -Session $Session -Autopilot $Autopilot) -Target $(if ($null -ne $result.Tenant) { $result.Tenant.TenantId }) -Catalog $Catalog

    $tasks = Get-ITPropertyValue $document 'tasks'
    $message = Get-ITRecordValue $tasks 'error'
    if ($tasks -isnot [System.Management.Automation.PSCustomObject] -or $null -ne $message) {
        $detail = $(if ($null -ne $message) { Format-ITFoundValue $message 300 } else { 'The record has nothing about the scheduled tasks.' })
        & $failed 'the scheduled tasks' $detail
        $result.Tasks = [pscustomobject]@{ Detail = $detail; Items = [object[]]@() }
    }
    else {
        $known = @{}
        foreach ($entry in $settings.tasks) { $known[[string]$entry.name] = $entry }
        $results = @{}
        foreach ($entry in $settings.taskResults) { $results[[long]$entry.code] = [string]$entry.text }
        $items = [object[]]@(foreach ($item in @(Get-ITRecordList (Get-ITPropertyValue $tasks 'items'))) {
                if ($item -isnot [System.Management.Automation.PSCustomObject]) { continue }
                $name = [string](Get-ITPropertyValue $item 'name')
                $path = [string](Get-ITPropertyValue $item 'path')
                $entry = $known[$name]
                $enrollment = $path -match [string]$settings.enrollmentTaskPath
                $code = Get-ITRecordValue $item 'lastResult'
                $number = $(if ($code -is [int] -or $code -is [long]) { [long]$code })
                $reference = $(if ($null -ne $entry -and $entry.reference) { Get-ITPropertyValue $Catalog.references ([string]$entry.reference) })
                [pscustomobject]@{
                    Label      = $(if ($null -ne $entry) { [string]$entry.label } elseif ($enrollment) { [string]$settings.enrollmentTaskLabel } else { Format-ITFoundValue $name 120 })
                    Use        = $(if ($null -ne $entry) { $entry.use })
                    Kind       = $(if ($enrollment) { 'Enrollment' } else { 'Join' })
                    State      = Format-ITFoundValue (Get-ITPropertyValue $item 'state') 40
                    LastRunUtc = ConvertTo-ITUtcValue (Get-ITPropertyValue $item 'lastRunUtc')
                    Result     = $(if ($null -ne $number) { '0x{0:x}' -f ($number -band 0xFFFFFFFFL) })
                    ResultText = $(if ($null -ne $number -and $results.ContainsKey($number)) { $results[$number] })
                    Detail     = $(if ($null -ne (Get-ITRecordValue $item 'error')) { Format-ITFoundValue (Get-ITRecordValue $item 'error') 300 })
                    Reference  = $(if ($null -ne $reference) { [pscustomobject]@{ title = [string]$reference.title; url = [string]$reference.url } })
                }
            })
        $result.Tasks = [pscustomobject]@{ Detail = $null; Items = $items }
    }

    $net = Get-ITPropertyValue $document 'netSetup'
    $message = Get-ITRecordValue $net 'error'
    $log = [ordered]@{ State = 'NotRead'; Detail = $null; LastWriteUtc = ConvertTo-ITUtcValue (Get-ITPropertyValue $net 'lastWriteUtc'); Truncated = (Get-ITPropertyValue $net 'truncated') -eq $true; Joins = [object[]]@(); Count = 0; Reference = $null }
    $reference = Get-ITPropertyValue $Catalog.references 'domainJoin'
    if ($null -ne $reference) { $log.Reference = [pscustomobject]@{ title = [string]$reference.title; url = [string]$reference.url } }
    if ($net -isnot [System.Management.Automation.PSCustomObject] -or $null -ne $message) {
        $log.Detail = $(if ($null -ne $message) { Format-ITFoundValue $message 300 } else { 'The record has nothing about NetSetup.log.' })
        & $failed 'NetSetup.log' $log.Detail
    }
    elseif ((Get-ITPropertyValue $net 'present') -ne $true) { $log.State = 'Absent'; $log.Detail = 'Windows had no NetSetup.log on this device.' }
    else {
        try {
            $status = @(Get-ITSourceStatus -Session $Session -Name 'Local:NetSetup')[0]
            if (-not $status.Present) { throw 'The record says the log was copied, but the package does not hold netsetup.log.' }
            $text = Get-ITSourceData -Session $Session -Name 'Local:NetSetup'
            $errors = @(Get-ITPropertyList (@(Get-ITSourceStatus -Session $Session -Name 'Local:NetSetup')[0]) 'Errors')
            if ($errors.Count) { throw [string]$errors[0] }
            $joins = @(Get-ITNetSetupJoin -Text ([string]$text) -Settings $settings.netSetup -References $Catalog.references)
            $log.Count = $joins.Count
            # '0x' and 16 digits is the longest code a number gives; a longer one was kept as found (Get-ITNetSetupJoin).
            $odd = @($joins | Where-Object { $null -ne $_.Code -and $_.Code.Length -gt 18 })
            if ($odd.Count) { Add-ITFactProblem -List $Problems -Area 'LocalIdentity' -Source 'Local:NetSetup' -Kind Unrecognised -Message "$($odd.Count) join(s) in netsetup.log end with a result code that is not a number Windows writes, first '$($odd[0].Code)'. The code is shown as found, without a meaning." }
            [Array]::Reverse($joins)
            $log.Joins = [object[]]@($joins | Select-Object -First 10)
            $log.State = 'Read'
            if ($log.Truncated) { $log.Detail = 'Only the end of the log was copied, so older joins may be missing.' }
        }
        catch {
            $log.Detail = Format-ITFoundValue $_.Exception.GetBaseException().Message 300
            & $failed 'netsetup.log in the package' $log.Detail
        }
    }
    $result.NetSetup = [pscustomobject]$log
    $result.Evidence = $(if ($notRead.Count -eq 0) { 'Read' } else { 'Partial' })
    if ($notRead.Count) { $result.Reason = "Not read on the device: $($notRead -join ', ')." }
    [pscustomobject]$result
}
