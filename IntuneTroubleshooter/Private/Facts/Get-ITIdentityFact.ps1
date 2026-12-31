function Get-ITIdentityFact {
    <#
    .SYNOPSIS
        Whether the device is joined to Microsoft Entra ID, enrolled in Intune, and sent to Intune's addresses for
        enrollment.
    .DESCRIPTION
        Reads dsregcmd /status (the join state and the MDM addresses under Tenant Details) and the export of
        HKLM\SOFTWARE\Microsoft\Enrollments. What an address should be, and the words of the findings, are data:
        Data/Facts/Identity.json.

        The enrollment decides whether a device is managed, not the address: Microsoft says that an MDM address does not
        mean that the device is managed. "Not enrolled" (None) is said only when the Enrollments export was read; without
        it the enrollment is Unknown and there is no finding about it.

        Findings, for a device that is joined to Microsoft Entra ID:
        - Not enrolled, and Windows has no MDM address: automatic enrollment is not set up, or the user is not in the MDM
          user scope. Not made for a hybrid joined device, which enrolls by Group Policy or Configuration Manager.
        - An MDM discovery or terms of use address that is not Intune's. High when the device is not enrolled, else Medium:
          then it is about the next device. Not made when another MDM product manages the device, and never for the
          addresses of Microsoft's other clouds.
        Get-ITFactFindingState gives the state.

        Events holds what the Admin log of the MDM provider says about automatic enrollment and a remote wipe
        (Get-ITIdentityEvent). Their findings are made after the flows (Get-ITIdentityEventFinding).

        An address is shown without its query and any user name in it (ADR-0013).
    .PARAMETER Autopilot
        The Autopilot facts (Facts.Autopilot), which hold the join state; read here when they were not made.
    .PARAMETER Entra
        The Microsoft Entra ID facts (Facts.Entra), for the time of the last join.
    .PARAMETER Device
        The device facts (Facts.Device), for when the device enrolled.
    .OUTPUTS
        IntuneTroubleshooter.IdentityFacts: Evidence (Read, Partial or NoEvidence), Reason, Join, Enrollment, Addresses,
        Steps, Events, EndUtc, References, Findings, Problems.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Session, [AllowNull()] $Autopilot, [AllowNull()] $Entra, [AllowNull()] $Device)
    $problems = New-Object 'System.Collections.Generic.List[object]'
    $result = [ordered]@{
        PSTypeName = 'IntuneTroubleshooter.IdentityFacts'
        Evidence = 'NoEvidence'; Reason = $null; Join = $null; Enrollment = $null; Addresses = [object[]]@(); Steps = [object[]]@(); Events = $null
        EndUtc = $null; References = $null; Findings = [object[]]@(); Problems = [object[]]@()
    }
    $catalog = $null
    try { $catalog = Get-ITFactCatalog -Name Identity }
    catch {
        Add-ITFactProblem -List $problems -Area 'Identity' -Source 'Data/Facts/Identity.json' -Message (Get-ITErrorText $_)
        $result.Reason = 'The identity data file could not be read.'
        $result.Problems = $problems.ToArray()
        return [pscustomobject]$result
    }
    $result.References = Get-ITPropertyValue $catalog 'references'
    if ($Session.PSObject.Properties['CollectedAtUtc'] -and $Session.CollectedAtUtc -is [datetime]) { $result.EndUtc = $Session.CollectedAtUtc }

    $result.Join = Get-ITIdentityJoin -Session $Session -Autopilot $Autopilot -Entra $Entra -Problems $problems
    $result.Enrollment = Get-ITIdentityEnrollment -Session $Session -Device $Device -Problems $problems
    $result.Addresses = [object[]]@(Get-ITIdentityAddress -Session $Session -Catalog $catalog -Join $result.Join -Problems $problems)
    $known = @($null -ne $result.Join.Entra; $result.Enrollment.State -ne 'Unknown')
    $result.Evidence = $(if ($known -notcontains $false) { 'Read' } elseif ($known -contains $true) { 'Partial' } else { 'NoEvidence' })
    $missing = @($(if (-not $known[0]) { $result.Join.Detail }); $(if (-not $known[1]) { $result.Enrollment.Detail })) | Where-Object { $_ }
    if ($missing) { $result.Reason = @($missing) -join ' ' }
    $result.Steps = [object[]]@(Get-ITIdentityStep -Join $result.Join -Enrollment $result.Enrollment)
    try { $result.Events = Get-ITIdentityEvent -Session $Session -Catalog $catalog -Problems $problems }
    catch { Add-ITFactProblem -List $problems -Area 'Identity' -Source ([string]$catalog.events.source) -Message "The events about enrollment and a remote wipe could not be sorted: $(Get-ITErrorText $_)" }
    try { $result.Findings = [object[]]@(ConvertTo-ITIdentityFinding -Identity ([pscustomobject]$result) -Catalog $catalog) }
    catch { Add-ITFactProblem -List $problems -Area 'Identity' -Source 'Identity' -Message "The findings could not be made: $(Get-ITErrorText $_)" }
    $result.Problems = $problems.ToArray()
    [pscustomobject]$result
}

function Get-ITIdentityJoin {
    <#
    .SYNOPSIS
        How the device is joined, from dsregcmd /status: EntraJoined, HybridJoined, DomainJoined, NotJoined, or Unknown with
        the reason in Detail.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Session, [AllowNull()] $Autopilot, [AllowNull()] $Entra, [Parameter(Mandatory)][AllowEmptyCollection()] $Problems)
    $part = Get-ITPropertyValue $Autopilot 'Joined'
    if ($null -eq $part) {
        # A mode without the Autopilot facts: the same reader, whose problems are then this area's.
        $found = New-Object 'System.Collections.Generic.List[object]'
        try { $part = Get-ITJoinedTenantFact -Session $Session -Catalog (Get-ITFactCatalog -Name Autopilot) -Problems $found }
        catch { Add-ITFactProblem -List $Problems -Area 'Identity' -Source 'Command:Dsregcmd' -Message (Get-ITErrorText $_) }
        foreach ($problem in $found) { $Problems.Add($problem) }
    }
    $values = @{}
    foreach ($name in 'AzureAdJoined', 'DomainJoined') {
        $fact = Get-ITPropertyValue $part $name
        $values[$name] = $(if ([string](Get-ITPropertyValue $fact 'Status') -eq 'Found' -and (Get-ITPropertyValue $fact 'Value') -is [bool]) { $fact.Value })
    }
    $isEntra = $values['AzureAdJoined']
    $isDomain = $values['DomainJoined']
    $detail = $null
    if ($null -eq $isEntra) {
        $detail = [string](Get-ITPropertyValue (Get-ITPropertyValue $part 'AzureAdJoined') 'Detail')
        if (-not $detail) { $detail = 'dsregcmd /status could not be read.' }
    }
    [pscustomobject]@{
        PSTypeName  = 'IntuneTroubleshooter.IdentityJoin'
        State       = $(if ($null -eq $isEntra) { 'Unknown' } elseif ($isEntra) { if ($isDomain) { 'HybridJoined' } else { 'EntraJoined' } } elseif ($isDomain) { 'DomainJoined' } else { 'NotJoined' })
        Entra       = $isEntra
        Domain      = $isDomain
        LastJoinUtc = Get-ITPropertyValue (Get-ITPropertyValue $Entra 'Joined') 'LastJoinUtc'
        Source      = [string](Get-ITPropertyValue $part 'Source')
        Detail      = $detail
    }
}

function Get-ITIdentityEnrollment {
    <#
    .SYNOPSIS
        Who manages the device: Intune, OtherProvider (named as found), None, or Unknown with the reason in Detail.
    .DESCRIPTION
        From the ProviderID values under HKLM\SOFTWARE\Microsoft\Enrollments. Settings.json lists the providers seen in
        packages: Intune's, and those Windows uses for itself, which manage nothing. Another name is OtherProvider. The MDM
        registry dump can show an enrollment, but its silence is not taken for None: it is not a full export of the key.
        Microsoft says that an entry can stay behind after a device is unenrolled, so Intune means that the entry is there.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Session, [AllowNull()] $Device, [Parameter(Mandatory)][AllowEmptyCollection()] $Problems)
    $enrolled = Get-ITPropertyValue $Device 'Enrolled'
    $made = {
        param([string] $State, [string[]] $Providers, [string] $Source, [string] $Detail)
        [pscustomobject]@{
            PSTypeName  = 'IntuneTroubleshooter.IdentityEnrollment'
            State       = $State
            Providers   = [string[]]@($Providers | Where-Object { $_ })
            EnrolledUtc = $(if ($State -eq 'Intune' -and [string](Get-ITPropertyValue $enrolled 'Status') -eq 'Found') { $enrolled.Value })
            Source      = $Source
            Detail      = $Detail
        }
    }
    try {
        $settings = (Get-ITFactCatalog -Name Device).registry.enrollments
        $types = @((Get-ITFactCatalog -Name Settings).enrollmentTypes)
        $intune = @((Get-ITFactCatalog -Name Device).intuneProviderIds) + @($types | Where-Object { $_.intune -eq $true } | ForEach-Object { [string]$_.providerId })
        $windows = @($types | Where-Object { $_.intune -ne $true } | ForEach-Object { [string]$_.providerId })
        $export = Find-ITFactSourceName -Session $Session -Pattern $settings.source
        $read = $false
        $why = 'The package has no export of the Enrollments registry key, so whether the device is enrolled is not known.'
        $others = New-Object 'System.Collections.Generic.List[string]'
        foreach ($name in @($(if ($export) { $export }); 'Registry:MdmDump')) {
            if (-not $name) { continue }
            $registry = Get-ITSourceData -Session $Session -Name $name
            $status = @(Get-ITSourceStatus -Session $Session -Name $name)[0]
            $errors = @(Get-ITPropertyList $status 'Errors')
            if ($name -eq $export) { foreach ($text in $errors) { Add-ITFactProblem -List $Problems -Area 'Identity' -Source $name -Message $text } }
            if ($null -eq $registry) { if ($name -eq $export) { $why = 'The export of the Enrollments registry key could not be read, so whether the device is enrolled is not known.' }; continue }
            $root = ConvertTo-ITRegistryPath -Path $settings.key
            $keys = @(Get-ITRegistryKey -Registry $registry -Path $root -Recurse)
            foreach ($key in $keys) {
                $relative = $key.Path.Substring([Math]::Min($key.Path.Length, $root.Length)).TrimStart('\')
                $value = $null
                if (-not $relative -or $relative.Contains('\') -or -not $key.Values.TryGetValue($settings.providerId, [ref] $value)) { continue }
                $provider = "$($value.Data)".Trim()
                if (-not $provider) { continue }
                if ($intune -contains $provider) { return & $made 'Intune' @($provider) $name $null }
                if ($windows -notcontains $provider -and -not $others.Contains($provider)) { $others.Add($provider) }
            }
            if ($name -eq $export) {
                if ($errors.Count) { $why = 'The export of the Enrollments registry key was read only in part, so whether the device is enrolled is not known.' }
                elseif ($keys.Count) { $read = $true }
                else { $why = 'The export of the Enrollments registry key holds nothing this module recognises, so whether the device is enrolled is not known.' }
            }
        }
        if ($others.Count) { return & $made 'OtherProvider' @($others | ForEach-Object { Format-ITFoundValue $_ 80 }) $export 'An enrollment that is not Intune''s was found.' }
        if ($read) { return & $made 'None' @() $export 'The Enrollments registry key holds no enrollment in Intune.' }
        return & $made 'Unknown' @() $export $why
    }
    catch {
        Add-ITFactProblem -List $Problems -Area 'Identity' -Source 'Enrollments' -Message (Get-ITErrorText $_)
        return & $made 'Unknown' @() $null 'The enrollments could not be read, so whether the device is enrolled is not known.'
    }
}

function Get-ITIdentityAddress {
    <#
    .SYNOPSIS
        The MDM addresses dsregcmd /status shows under Tenant Details, each compared with Intune's.
    .DESCRIPTION
        State: Match, Different, Empty (the line has no value), NotListed (the line is not there), OtherCloud (Intune for US
        Government or operated by 21Vianet), OtherMicrosoft (a Microsoft host that is not documented for this, not judged),
        NotJudged (no documented value). Nothing when the device is not joined: Microsoft says that the section is only
        there for a joined device. Host and path are compared without regard to case, as Microsoft writes them in both.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Session, [Parameter(Mandatory)] $Catalog, [Parameter(Mandatory)] $Join, [Parameter(Mandatory)][AllowEmptyCollection()] $Problems)
    if ($Join.Entra -ne $true) { return }
    $section = $null
    try {
        $sections = Get-ITPropertyValue (Get-ITSourceData -Session $Session -Name $Catalog.dsregcmd.source) 'Sections'
        if ($null -ne $sections -and $sections.Contains($Catalog.dsregcmd.section)) { $section = $sections[$Catalog.dsregcmd.section] }
    }
    catch { Add-ITFactProblem -List $Problems -Area 'Identity' -Source $Catalog.dsregcmd.source -Message (Get-ITErrorText $_) }
    # Without the section nothing is known about the addresses: an old or cut-off output, never "no address".
    if ($null -eq $section -or $section.Count -eq 0) { return }
    foreach ($entry in $Catalog.addresses) {
        $listed = $section.Contains([string]$entry.field)
        $text = $(if ($listed) { "$($section[[string]$entry.field])".Trim() } else { '' })
        $state = $(if (-not $listed) { 'NotListed' } elseif (-not $text) { 'Empty' } else { 'Different' })
        $shown = $null
        $address = $null
        $cloud = $null
        $why = $null
        if ($text) {
            $web = [uri]::TryCreate($text, [UriKind]::Absolute, [ref] $address) -and $address.Scheme -in 'http', 'https' -and $address.Host
            $shown = $(if ($web) { Format-ITFoundValue "$($address.Scheme)://$($address.Host)$(if (-not $address.IsDefaultPort) { ":$($address.Port)" })$($address.AbsolutePath)" 200 } else { Format-ITFoundValue (($text -split '[?#]')[0]) 200 })
            $server = $(if ($web) { $address.Host.ToLowerInvariant() })
            $other = @($Catalog.clouds | Where-Object { $web -and $server.EndsWith([string]$_.end) })
            if ($other.Count) { $state = 'OtherCloud'; $cloud = [string]$other[0].name }
            elseif (-not $entry.expected) { $state = 'NotJudged' }
            elseif (-not $web) { $why = 'It is not a web address.' }
            elseif ($server -eq $entry.host) {
                if ($address.AbsolutePath.TrimEnd('/') -ne $entry.path) { $why = "The host is Intune's, but the path is not." }
                elseif ($address.Scheme -ne 'https' -or -not $address.IsDefaultPort) { $why = "The host and path are Intune's, but it is not the https address." }
                else { $state = 'Match' }
            }
            elseif (@($Catalog.microsoftEnds | Where-Object { $server.EndsWith([string]$_) }).Count) { $state = 'OtherMicrosoft' }
            else { $why = "The host $(Format-ITFoundValue $server 120) does not belong to Intune." }
        }
        [pscustomobject]@{
            PSTypeName = 'IntuneTroubleshooter.IdentityAddress'
            Id         = [string]$entry.id
            Field      = [string]$entry.field
            Label      = [string]$entry.label
            Use        = [string]$entry.use
            Found      = $shown
            Expected   = $(if ($entry.expected) { [string]$entry.expected })
            State      = $state
            Cloud      = $cloud
            Why        = $why
            Mark       = [string]$entry.mark
            Reference  = [string]$entry.reference
        }
    }
}

function Get-ITIdentityStep {
    <#
    .SYNOPSIS
        The path from the join to management, in the states of the issue map: joined, then enrolled.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Join, [Parameter(Mandatory)] $Enrollment)
    $joined = $(if ($Join.Entra -eq $true) { 'completed' } elseif ($Join.Entra -eq $false) { 'notReached' } else { 'noEvidence' })
    [pscustomobject]@{ PSTypeName = 'IntuneTroubleshooter.IdentityStep'; Id = 'join'; Label = 'Joined to Microsoft Entra ID'; State = $joined; FirstUtc = $(if ($joined -eq 'completed') { $Join.LastJoinUtc }); LastUtc = $null; Code = $null }
    $enrolled = $(switch ($Enrollment.State) { 'Intune' { 'completed' } 'OtherProvider' { 'completed' } 'None' { 'notReached' } default { 'noEvidence' } })
    [pscustomobject]@{ PSTypeName = 'IntuneTroubleshooter.IdentityStep'; Id = 'enroll'; Label = $(if ($Enrollment.State -eq 'OtherProvider') { 'Enrolled with another product' } else { 'Enrolled in Intune' }); State = $enrolled; FirstUtc = $Enrollment.EnrolledUtc; LastUtc = $null; Code = $null }
}

function Test-ITIdentityJustJoined {
    <#
    .SYNOPSIS
        Whether the device joined so shortly before the collection that enrollment may not have finished
        (justJoinedMinutes in the data file, unconfirmed).
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([Parameter(Mandatory)] $Identity, [Parameter(Mandatory)] $Catalog)
    $join = Get-ITPropertyValue (Get-ITPropertyValue $Identity 'Join') 'LastJoinUtc'
    $end = Get-ITPropertyValue $Identity 'EndUtc'
    if ($join -isnot [datetime] -or $end -isnot [datetime]) { return $false }
    $minutes = ($end - $join).TotalMinutes
    $minutes -ge 0 -and $minutes -lt [double]$Catalog.justJoinedMinutes
}

function ConvertTo-ITIdentityFinding {
    <#
    .SYNOPSIS
        The fact findings about enrollment: at most one for a missing MDM address, or one for a wrong one. InstanceKey is
        'enrollment|<none or address>'.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Identity, [Parameter(Mandatory)] $Catalog)
    $join = $Identity.Join
    $enrollment = $Identity.Enrollment
    if ($join.Entra -ne $true -or $enrollment.State -eq 'OtherProvider') { return }
    $byId = @{}
    foreach ($address in $Identity.Addresses) { $byId[$address.Id] = $address }
    $discovery = $byId['discovery']
    if ($null -eq $discovery) { return }
    $terms = $byId['termsOfUse']
    $none = $enrollment.State -eq 'None'
    # Microsoft explains an empty address. A line that is not there at all is an output this module does not know.
    $noAddress = $discovery.State -eq 'Empty'
    # The terms of use address counts only beside a discovery address: without that one, automatic enrollment is not set up
    # for this user, and all three are empty.
    $wrong = @(if ($discovery.State -eq 'Different') { $discovery }; if ($null -ne $terms -and $discovery.State -notin 'Empty', 'NotListed', 'OtherCloud' -and $terms.State -in 'Different', 'Empty') { $terms })

    $rule = $null
    $title = $null
    $summary = $null
    $recommendations = @()
    $id = $null
    $key = $null
    $severity = $null
    $not = 'This device is joined to Microsoft Entra ID but not enrolled in Intune, so it gets no policies or apps from Intune.'
    if ($none -and $noAddress) {
        if ($join.State -eq 'HybridJoined') { return }
        $rule = $Catalog.findings.notEnrolled
        $id = [string]$rule.id
        $key = 'enrollment|none'
        $severity = [string]$rule.severity
        $title = 'The device is joined to Microsoft Entra ID but not enrolled in Intune: Windows has no MDM address'
        $summary = "$not The MDM address in dsregcmd /status is empty, so Windows had nowhere to enroll it."
        $recommendations = @($rule.recommendations)
    }
    elseif ($wrong.Count) {
        $rule = $Catalog.findings.address
        $first = $wrong[0]
        $isDiscovery = $first.Id -eq 'discovery'
        $id = "$($rule.id).$(if ($isDiscovery) { 'Discovery' } else { 'TermsOfUse' })"
        $key = 'enrollment|address'
        $severity = $(if ($none) { [string]$rule.severity } else { [string]$rule.enrolledSeverity })
        $title = "$(if ($none) { 'The device is joined but not enrolled in Intune, and the' } else { 'The' }) $($first.Label) $(if ($first.State -eq 'Empty') { 'is empty' } else { "is not Intune's" })"
        $parts = @(foreach ($address in $wrong) { "The $($address.Label) $(if ($address.State -eq 'Empty') { 'is empty' } else { "is $($address.Found). $($address.Why)".TrimEnd('.') }). Intune's is $($address.Expected)." })
        $effect = $(if ($none) { $not } elseif ($enrollment.State -eq 'Intune') { 'This device is enrolled, so nothing is wrong with it now.' } else { 'Whether this device is enrolled is not known.' })
        $next = $(if ($isDiscovery) { 'Every device of this tenant that joins with this address can end up joined but not managed.' } else { 'Microsoft gives this as a cause of enrollment that stops with a message about the terms of use.' })
        $summary = "$effect $($parts -join ' ') $next"
        $recommendations = @([string]$rule.restore; $(if ($none) { [string]$rule.enroll }); [string]$rule.otherProduct)
    }
    else { return }

    $lines = @("AzureAdJoined : YES; DomainJoined : $(if ($join.Domain) { 'YES' } elseif ($null -eq $join.Domain) { '(not known)' } else { 'NO' })") + @(foreach ($address in $Identity.Addresses) { "$($address.Field) : $(if ($address.Found) { $address.Found } elseif ($address.State -eq 'NotListed') { '(line not there)' } else { '(empty)' })" })
    $evidence = @(
        New-ITAutopilotEvidence -SourceFile $join.Source -Record $null -Excerpt ($lines -join '; ')
        if ($none) { New-ITAutopilotEvidence -SourceFile $enrollment.Source -Record $null -Excerpt $enrollment.Detail }
    )
    [pscustomobject]@{
        PSTypeName      = 'IntuneTroubleshooter.FactFinding'
        Id              = $id
        Category        = 'Identity'
        Title           = $title
        Severity        = $severity
        Confidence      = [string]$rule.confidence
        Summary         = $summary
        Cause           = [string]$rule.cause
        CauseConfidence = [string]$rule.causeConfidence
        Mark            = 'Documented'
        Recommendations = [string[]]@($recommendations | Where-Object { $_ })
        References      = @(foreach ($name in $rule.references) { $reference = Get-ITPropertyValue $Catalog.references $name; if ($null -ne $reference) { [pscustomobject]@{ title = [string]$reference.title; url = [string]$reference.url } } })
        Evidence        = $evidence
        Setting         = $null
        InstanceKey     = $key
        Subject         = 'Enrollment in Intune'
        Problem         = New-ITFindingProblem ([string]$rule.title) ([string]$rule.many)
        ErrorCode       = $null
    }
}
