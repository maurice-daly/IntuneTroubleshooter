function Get-ITAutopilotFact {
    <#
    .SYNOPSIS
        The Autopilot registration facts: the Autopilot profile the device downloaded, the tenant the device is joined to
        and whether the two agree, the TPM state, and the Autopilot hardware hash, with their fact findings.
    .DESCRIPTION
        Reads, each on its own (owner decision of 20 December 2026, docs/adr/0013-security-and-privacy.md):
        - Profile: AutopilotDDSZTDFile.json in the MDM diagnostics cab (source Json:AutopilotDDSZTDFile), the profile
          the device downloaded from the Windows Autopilot service (ConvertFrom-ITAutopilotProfile). Profile.Copies and
          Profile.Settings: the profile's settings from every copy the package holds (the ZTD file, and in the MDM
          registry dump Provisioning\Diagnostics\Autopilot and AutopilotPolicyCache), each value with its copy, field
          and basis, and whether the copies agree (Get-ITAutopilotProfileCopy, Get-ITAutopilotProfileSetting).
        - ProfileDownload: whether the device holds a profile, and when not, why (Get-ITAutopilotProfileDownload); a
          failed request is a fact finding (Autopilot.ProfileNotDownloaded).
        - DeploymentType: what the profile sets (user-driven Entra or hybrid join, or unknown) and, apart from it, what
          the package shows ran (an Autopilot profile, device preparation, not Autopilot), each with its evidence and
          what is missing (Get-ITAutopilotDeploymentType).
        - LoggedOobeSettings: the OOBE settings Autopilot logged applying (event 109; Get-ITLoggedOobeSetting).
        - JoinComparison: the profile's join type against dsregcmd's join state (Compare-ITAutopilotJoinType); a clear
          difference is a fact finding (Autopilot.JoinTypeMismatch).
        - Joined: the tenant dsregcmd /status shows the device joined to (source Command:Dsregcmd, already read for the
          device name; Get-ITJoinedTenantFact).
        - TenantComparison: the profile's tenant ID, as every copy gives it, against the joined tenant ID
          (Compare-ITAutopilotTenant): Match, Differ (a fact finding, Autopilot.TenantMismatch) or CannotTell (either side
          missing or not recognised, or the copies disagreeing, with the reason; no finding).
        - Tpm: TpmHliInfo_Output.txt in the cab (source Text:TpmHliInfo; ConvertFrom-ITTpmHliInfo). A fact finding
          (Autopilot.TpmAttestationNotReady) when the file says the TPM is not ready for attestation, is not version 2.0,
          or the firmware is not UEFI. Self-deploying mode and pre-provisioning need TPM 2.0 attestation; Microsoft
          documents no field of the profile that names its mode, so AttestationNeeded (Get-ITAttestationNeed) is true only
          when the profile sets the decoder's TPM attestation bits, false only when the device holds no Autopilot profile,
          and otherwise NotDetermined, which the finding then says, never guessing.
        - HardwareHash: DeviceHash_<device>.csv in the cab (source Text:DeviceHash; ConvertFrom-ITDeviceHashCsv): the
          serial number, Windows product ID and hardware hash, in Autopilot's import format. The hash is held in the
          result for the HTML report, which shows it folded; it is never written into a problem, a note or a detail.

        A file that is not in the package is NotFound, with why (no cab, or a cab without the file): no evidence, not a
        problem. A file that could not be read is Unreadable, with the source's error as a problem. A value or layout
        this module does not recognise is Unrecognised, with what was found (cut to 100 characters) as a problem of kind
        Unrecognised. A bit of CloudAssignedOobeConfig is decoded only from Microsoft's documentation or the decoder
        Get-AutopilotDiagnostics 5.6 (ConvertFrom-ITOobeConfig); any other is 'unrecognised bit 0x..', a problem of kind
        Unrecognised.
    .OUTPUTS
        An object with Autopilot (IntuneTroubleshooter.AutopilotFacts), Findings, Problems and Notes.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Session)
    $problems = New-Object 'System.Collections.Generic.List[object]'
    $notes = New-Object 'System.Collections.Generic.List[string]'
    $findings = New-Object 'System.Collections.Generic.List[object]'
    $done = {
        param($Facts)
        [pscustomobject]@{ PSTypeName = 'IntuneTroubleshooter.AutopilotFactSet'; Autopilot = $Facts; Findings = $findings.ToArray(); Problems = $problems.ToArray(); Notes = [string[]]$notes.ToArray() }
    }
    $catalog = $null
    try { $catalog = Get-ITFactCatalog -Name Autopilot }
    catch {
        Add-ITFactProblem -List $problems -Area 'Autopilot' -Source 'Data/Facts/Autopilot.json' -Message (Get-ITErrorText $_)
        return & $done $null
    }
    $sources = $catalog.sources
    $files = $catalog.files
    # An MDM cab that could not be read is one problem here, not one per file: each part then says so in its Detail.
    try {
        $cabs = @($Session.Nested | Where-Object { $_.Kind -eq 'MdmCab' })
        if ($cabs.Count -and -not @($cabs | Where-Object { -not $_.Problem }).Count) {
            Add-ITFactProblem -List $problems -Area 'Autopilot' -Source ([string]$cabs[0].DisplayPath) -Message "The MDM diagnostics cab could not be read, so the Autopilot registration cannot be read: $(Format-ITFoundValue $cabs[0].Problem 300)"
        }
    }
    catch { Add-ITFactProblem -List $problems -Area 'Autopilot' -Source 'MDM diagnostics cab' -Message (Get-ITErrorText $_) }

    # Each part in its own try/catch: one that fails is Unreadable with its problem, and the others are still made.
    $apProfile = $null
    $ztdRead = $null
    try {
        $ztdRead = Read-ITAutopilotSource -Session $Session -Name $sources.profile -File $files.profile -Problems $problems
        $apProfile = $(if ($ztdRead.Status -eq 'Found') { ConvertFrom-ITAutopilotProfile -Content $ztdRead.Data -SourceFile $ztdRead.Source -Catalog $catalog -Problems $problems }
            else { New-ITAutopilotProfilePart -Catalog $catalog -Status $ztdRead.Status -Source $ztdRead.Source -Detail $ztdRead.Detail })
    }
    catch {
        Add-ITFactProblem -List $problems -Area 'Autopilot' -Source $sources.profile -Message (Get-ITErrorText $_)
        $apProfile = New-ITAutopilotProfilePart -Catalog $catalog -Status Unreadable -Source $sources.profile -Detail "The Autopilot profile could not be read: $(Get-ITErrorText $_)"
        $ztdRead = [pscustomobject]@{ Status = 'Unreadable'; Data = $null; Source = $sources.profile; Detail = $apProfile.Detail }
    }

    # The profile's settings from every copy (the ZTD file, the registry and its policy cache), with whether they agree.
    $copies = $null
    $settings = @()
    try {
        $copies = Get-ITAutopilotProfileCopy -Session $Session -Catalog $catalog -ZtdRead $ztdRead -Problems $problems
        $settings = @(Get-ITAutopilotProfileSetting -Copies $copies -Catalog $catalog -Problems $problems -Notes $notes)
    }
    catch {
        $message = Get-ITErrorText $_
        Add-ITFactProblem -List $problems -Area 'Autopilot' -Source 'Autopilot profile settings' -Message $message
        if ($null -eq $copies) {
            $copies = [ordered]@{}
            foreach ($name in 'ztd', 'registry', 'cacheKey', 'cache', 'devicePreparation') { $copies[$name] = [pscustomobject]@{ Name = $name; Label = $name; Status = 'Unreadable'; Source = $null; Detail = "The copies of the Autopilot profile could not be read: $message"; Data = $null } }
        }
    }
    try {
        $apProfile | Add-Member -NotePropertyName Copies -NotePropertyValue @(foreach ($copy in $copies.Values) { if ($copy.Name -ne 'devicePreparation') { [pscustomobject]@{ Name = $copy.Name; Label = $copy.Label; Status = $copy.Status; Source = $copy.Source; Detail = $copy.Detail } } }) -Force
        $apProfile | Add-Member -NotePropertyName Settings -NotePropertyValue $settings -Force
    }
    catch { Add-ITFactProblem -List $problems -Area 'Autopilot' -Source 'Autopilot profile settings' -Message (Get-ITErrorText $_) }

    $logged = $null
    try { $logged = Get-ITLoggedOobeSetting -Session $Session -Catalog $catalog -Problems $problems }
    catch {
        Add-ITFactProblem -List $problems -Area 'Autopilot' -Source $sources.events -Message (Get-ITErrorText $_)
        $logged = [pscustomobject]@{ Status = 'Unreadable'; Source = $null; Detail = "The Autopilot event log could not be read: $(Get-ITErrorText $_)"; Basis = $null; Items = @() }
    }

    $download = $null
    try { $download = Get-ITAutopilotProfileDownload -Settings $settings -Catalog $catalog }
    catch {
        Add-ITFactProblem -List $problems -Area 'Autopilot' -Source 'Autopilot profile download' -Message (Get-ITErrorText $_)
        $download = [pscustomobject]@{ State = 'CannotTell'; Reason = "Whether the device holds an Autopilot profile could not be worked out: $(Get-ITErrorText $_)"; ErrorCode = $null; ErrorReason = $null; Evidence = @() }
    }

    $deployment = $null
    try { $deployment = Get-ITAutopilotDeploymentType -Settings $settings -Copies $copies -Download $download -Catalog $catalog -Problems $problems }
    catch {
        Add-ITFactProblem -List $problems -Area 'Autopilot' -Source 'Autopilot deployment type' -Message (Get-ITErrorText $_)
        $deployment = [pscustomobject]@{ Value = 'Unknown'; Text = 'Unknown'; Evidence = @(); Missing = [string[]]@("The deployment type could not be worked out: $(Get-ITErrorText $_)"); Profile = $null; Run = $null }
    }

    $joined = $null
    try { $joined = Get-ITJoinedTenantFact -Session $Session -Catalog $catalog -Problems $problems }
    catch {
        Add-ITFactProblem -List $problems -Area 'Autopilot' -Source $sources.dsregcmd -Message (Get-ITErrorText $_)
        $joined = New-ITJoinedTenantPart -Status Unreadable -Source $sources.dsregcmd -Detail "dsregcmd /status could not be read: $(Get-ITErrorText $_)"
    }

    # The profile's tenant as all copies give it (copies that disagree cannot be compared), and its download time.
    $profileView = $null
    $comparison = $null
    try {
        $tenantSetting = Get-ITAutopilotSettingItem -Settings $settings -Name 'TenantId'
        $profileView = [pscustomobject]@{
            TenantId            = $tenantSetting
            TenantDomain        = (Get-ITAutopilotSettingItem -Settings $settings -Name 'TenantDomain')
            PolicyDownloadedUtc = (Get-ITAutopilotSettingItem -Settings $settings -Name 'PolicyDownloadDate')
            Source              = @(foreach ($entry in @(Get-ITPropertyList $tenantSetting 'Sources')) { if ($entry.Status -eq 'Found') { $entry.File } }) | Select-Object -First 1
        }
        $comparison = Compare-ITAutopilotTenant -AutopilotProfile $profileView -Joined $joined
    }
    catch {
        Add-ITFactProblem -List $problems -Area 'Autopilot' -Source 'Tenant comparison' -Message (Get-ITErrorText $_)
        $comparison = [pscustomobject]@{ State = 'CannotTell'; Reason = "The tenants could not be compared: $(Get-ITErrorText $_)"; ProfileTenantId = $null; ProfileTenantDomain = $null; JoinedTenantId = $null; JoinedTenantName = $null }
    }

    $joinComparison = $null
    try { $joinComparison = Compare-ITAutopilotJoinType -Settings $settings -Joined $joined }
    catch {
        Add-ITFactProblem -List $problems -Area 'Autopilot' -Source 'Join type comparison' -Message (Get-ITErrorText $_)
        $joinComparison = [pscustomobject]@{ State = 'CannotTell'; Reason = "The join types could not be compared: $(Get-ITErrorText $_)"; ProfileJoinMethod = $null; ProfileJoinText = $null; ProfileSource = $null; AzureAdJoined = $null; DomainJoined = $null; JoinedSource = $null }
    }

    $tpm = $null
    try {
        $read = Read-ITAutopilotSource -Session $Session -Name $sources.tpm -File $files.tpm -Problems $problems
        $tpm = $(if ($read.Status -eq 'Found') { ConvertFrom-ITTpmHliInfo -Text $read.Data -SourceFile $read.Source -Catalog $catalog -Problems $problems }
            else { New-ITTpmPart -Status $read.Status -Source $read.Source -Detail $read.Detail })
    }
    catch {
        Add-ITFactProblem -List $problems -Area 'Autopilot' -Source $sources.tpm -Message (Get-ITErrorText $_)
        $tpm = New-ITTpmPart -Status Unreadable -Source $sources.tpm -Detail "The TPM state could not be read: $(Get-ITErrorText $_)"
    }
    try { $tpm | Add-Member -NotePropertyName AttestationNeeded -NotePropertyValue (Get-ITAttestationNeed -DeploymentType $deployment -Catalog $catalog) -Force }
    catch { Add-ITFactProblem -List $problems -Area 'Autopilot' -Source 'Attestation need' -Message (Get-ITErrorText $_) }

    $hash = $null
    try {
        $read = Read-ITAutopilotSource -Session $Session -Name $sources.hash -File $files.hash -Problems $problems
        $hash = $(if ($read.Status -eq 'Found') { ConvertFrom-ITDeviceHashCsv -Text $read.Data -SourceFile $read.Source -Catalog $catalog -Problems $problems }
            else { New-ITDeviceHashPart -Status $read.Status -Source $read.Source -Detail $read.Detail })
        $hash.OtherFiles = [string[]]@($read.Alternates)
        if ($hash.OtherFiles.Count) { $notes.Add("The MDM diagnostics cab holds $($hash.OtherFiles.Count + 1) DeviceHash_*.csv files; only $($read.Source) was read.") }
    }
    catch {
        Add-ITFactProblem -List $problems -Area 'Autopilot' -Source $sources.hash -Message (Get-ITErrorText $_)
        $hash = New-ITDeviceHashPart -Status Unreadable -Source $sources.hash -Detail "The hardware hash could not be read: $(Get-ITErrorText $_)"
    }

    # Fact findings, each on its own.
    try {
        $finding = New-ITTenantMismatchFinding -Comparison $comparison -AutopilotProfile $profileView -Joined $joined -Catalog $catalog
        if ($null -ne $finding) { $findings.Add($finding) }
    }
    catch { Add-ITFactProblem -List $problems -Area 'Autopilot' -Source 'Autopilot.TenantMismatch' -Message "The tenant finding could not be made: $(Get-ITErrorText $_)" }
    try {
        $finding = New-ITTpmAttestationFinding -Tpm $tpm -Catalog $catalog
        if ($null -ne $finding) { $findings.Add($finding) }
    }
    catch { Add-ITFactProblem -List $problems -Area 'Autopilot' -Source 'Autopilot.TpmAttestationNotReady' -Message "The TPM finding could not be made: $(Get-ITErrorText $_)" }
    try {
        $finding = New-ITProfileNotDownloadedFinding -Download $download -Settings $settings -Catalog $catalog
        if ($null -ne $finding) { $findings.Add($finding) }
    }
    catch { Add-ITFactProblem -List $problems -Area 'Autopilot' -Source 'Autopilot.ProfileNotDownloaded' -Message "The profile download finding could not be made: $(Get-ITErrorText $_)" }
    try {
        $finding = New-ITJoinTypeMismatchFinding -Comparison $joinComparison -Settings $settings -Catalog $catalog
        if ($null -ne $finding) { $findings.Add($finding) }
    }
    catch { Add-ITFactProblem -List $problems -Area 'Autopilot' -Source 'Autopilot.JoinTypeMismatch' -Message "The join type finding could not be made: $(Get-ITErrorText $_)" }

    & $done ([pscustomobject]@{
            PSTypeName         = 'IntuneTroubleshooter.AutopilotFacts'
            Profile            = $apProfile
            DeploymentType     = $deployment
            ProfileDownload    = $download
            LoggedOobeSettings = $logged
            Joined             = $joined
            TenantComparison   = $comparison
            JoinComparison     = $joinComparison
            Tpm                = $tpm
            HardwareHash       = $hash
        })
}

function Read-ITAutopilotSource {
    <#
    .SYNOPSIS
        Reads one session source for the Autopilot facts: its data, the file it came from, and whether it was found.
    .DESCRIPTION
        Status is Found (Data holds what the source's parser gave: text, or the JSON's objects), NotFound (the package
        has no such file: Detail says whether there is no MDM diagnostics cab or the cab lacks the file; no evidence, not
        a problem) or Unreadable (the source's errors, each recorded as a problem). The source's warnings are recorded as
        problems of kind Unrecognised. Alternates lists the other copies the session found and did not read.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] $Session,
        [Parameter(Mandatory)][string] $Name,
        [Parameter(Mandatory)][string] $File,
        [Parameter(Mandatory)][AllowEmptyCollection()] $Problems
    )
    $data = Get-ITSourceData -Session $Session -Name $Name
    $status = @(Get-ITSourceStatus -Session $Session -Name $Name)[0]
    $source = $(if (@($status.Files).Count) { [string]$status.Files[0] } else { $null })
    foreach ($warning in @($status.Warnings)) { Add-ITFactProblem -List $Problems -Area 'Autopilot' -Source $Name -Message $warning -Kind Unrecognised }
    $errors = @($status.Errors)
    foreach ($text in $errors) { Add-ITFactProblem -List $Problems -Area 'Autopilot' -Source $Name -Message $text }
    $result = [pscustomobject]@{ Status = 'Found'; Data = $data; Source = $source; Detail = $null; Alternates = [string[]]@($status.Alternates) }
    if ($errors.Count) {
        $result.Status = 'Unreadable'
        $result.Data = $null
        $result.Detail = "$(if ($source) { $source } else { $File }) could not be read: $(Format-ITFoundValue ($errors -join '; ') 300)"
        return $result
    }
    if ($status.Present) { return $result }
    $result.Status = 'NotFound'
    $cabs = @($Session.Nested | Where-Object { $_.Kind -eq 'MdmCab' })
    $readable = @($cabs | Where-Object { -not $_.Problem })
    if ($cabs.Count -eq 0) { $result.Detail = "The package has no MDM diagnostics cab, so it has no $File." }
    elseif ($readable.Count -eq 0) {
        $result.Status = 'Unreadable'
        $result.Detail = "The MDM diagnostics cab could not be read: $(Format-ITFoundValue $cabs[0].Problem 300)"
    }
    else { $result.Detail = "The MDM diagnostics cab ($($readable[0].DisplayPath)) has no $File. MdmDiagnosticsTool writes it with its Autopilot area, which Intune's Collect diagnostics uses; a package collected on the device has it when New-IntuneDiagnosticPackage ran elevated and its question about the Autopilot files was answered with yes (or -IncludeAutopilot -Force was given), unless that run of MdmDiagnosticsTool failed." }
    $result
}

function New-ITAutopilotFactGroup {
    <#
    .SYNOPSIS
        A set of facts that all have the same status, source and detail: the facts of a file that was not read.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Creates an in-memory object only.')]
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param([Parameter(Mandatory)][string[]] $Name, [Parameter(Mandatory)][string] $Status, [AllowNull()][string] $Source, [AllowNull()][string] $Detail)
    $group = [ordered]@{}
    foreach ($item in $Name) { $group[$item] = New-ITFact -Name $item -Status $Status -Source $Source -Detail $Detail }
    $group
}

function New-ITAutopilotProfilePart {
    <#
    .SYNOPSIS
        The Profile part when AutopilotDDSZTDFile.json was not read (or not recognised): every fact with the part's
        status and why.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Creates an in-memory object only.')]
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Catalog, [Parameter(Mandatory)][string] $Status, [AllowNull()][string] $Source, [AllowNull()][string] $Detail)
    $part = [ordered]@{ Status = $Status; Source = $Source; Detail = $Detail; Basis = (Get-ITAutopilotProfileBasis -Catalog $Catalog) }
    $group = New-ITAutopilotFactGroup -Name ([string[]]@($Catalog.profileFields.PSObject.Properties.Name)) -Status $Status -Source $Source -Detail $Detail
    foreach ($key in $group.Keys) { $part[$key] = $group[$key] }
    [pscustomobject]$part
}

function Get-ITAutopilotProfileBasis {
    <#
    .SYNOPSIS
        Which fields of the profile file Microsoft documents and which are observed only, for the report.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] $Catalog)
    $documented = @($Catalog.documentedFields) -join ', '
    "Microsoft documents $documented for AutopilotConfigurationFile.json and for the registry copy of the downloaded profile; AutopilotDDSZTDFile.json uses the same names (observed). Its other fields are observed in packages, not documented."
}

function ConvertFrom-ITAutopilotProfile {
    <#
    .SYNOPSIS
        The facts of AutopilotDDSZTDFile.json, the Autopilot profile the device downloaded.
    .DESCRIPTION
        Content is the file's JSON as ConvertFrom-ITJson gives it (strings stay text). Each field of profileFields in
        Data/Facts/Autopilot.json becomes a fact:
        - Text fields (tenant domain, profile name, device name template, language, region): trimmed text; missing, null
          or empty is NotFound; another type is Unrecognised.
        - TenantId, ZtdRegistrationId and EntraDeviceId must be a GUID without braces (Microsoft: the tenant ID
          "shouldn't include braces"); anything else is Unrecognised. An empty CloudAssignedTenantId is NotFound: for
          the registry copy of the same value Microsoft documents that blank means the device is not registered with
          Windows Autopilot.
        - JoinMethod and ForcedEnrollment: the number and Microsoft's meaning (joinMethods, forcedEnrollment); a number
          Microsoft does not document, or a value that is not a whole number, is Unrecognised.
        - PolicyDownloadedUtc: PolicyDownloadDate as UTC (yyyy-MM-ddTHH:mm:ssZ, with or without fractions of a second);
          another form is Unrecognised.
        - ExplicitAssignment: IsExplicitProfileAssignment, true or false; anything else is Unrecognised.
        - OobeConfig: ConvertFrom-ITOobeConfig: the number and each bit set, decoded only from cited meanings (Microsoft's
          bits, then Get-AutopilotDiagnostics 5.6's); any other bit is 'unrecognised bit 0x..' (its problem is recorded once,
          by Get-ITAutopilotProfileSetting).
        Fields the module does not use are ignored. Every Unrecognised value is also a problem (Area Autopilot, kind
        Unrecognised) naming the file and the field.
    #>
    [CmdletBinding()]
    param(
        [AllowNull()] $Content,
        [AllowNull()][string] $SourceFile,
        [Parameter(Mandatory)] $Catalog,
        [Parameter(Mandatory)][AllowEmptyCollection()] $Problems
    )
    if (-not $SourceFile) { $SourceFile = 'AutopilotDDSZTDFile.json' }
    $leaf = $SourceFile.Replace('\', '/').Split('/')[-1]
    if ($Content -isnot [System.Management.Automation.PSCustomObject]) {
        $detail = $(if ($null -eq $Content) { "$leaf is empty." } else { "$leaf does not hold a JSON object: '$(Format-ITFoundValue ([string]$Content))'." })
        Add-ITFactProblem -List $Problems -Area 'Autopilot' -Source $SourceFile -Message $detail -Kind Unrecognised
        return New-ITAutopilotProfilePart -Catalog $Catalog -Status Unrecognised -Source $SourceFile -Detail $detail
    }
    $fields = $Catalog.profileFields
    $unknown = {
        param([string] $Name, [string] $Field, [string] $Text)
        Add-ITFactProblem -List $Problems -Area 'Autopilot' -Source "$SourceFile ($Field)" -Message $Text -Kind Unrecognised
        New-ITFact -Name $Name -Status Unrecognised -Source "$SourceFile ($Field)" -Detail $Text
    }
    # The value of a field, or a NotFound fact when it is missing or null ($Missing is set).
    $read = {
        param([string] $Name)
        $field = [string](Get-ITPropertyValue $fields $Name)
        $property = $Content.PSObject.Properties[$field]
        if ($null -eq $property) { return [pscustomobject]@{ Field = $field; Value = $null; Missing = (New-ITFact -Name $Name -Status NotFound -Source $SourceFile -Detail "$leaf has no $field.") } }
        if ($null -eq $property.Value) { return [pscustomobject]@{ Field = $field; Value = $null; Missing = (New-ITFact -Name $Name -Status NotFound -Source "$SourceFile ($field)" -Detail "$field is null.") } }
        [pscustomobject]@{ Field = $field; Value = $property.Value; Missing = $null }
    }
    $guid = '^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$'
    $textFact = {
        param([string] $Name, [string] $Shape, [string] $ShapeText, [string] $EmptyText)
        $item = & $read $Name
        if ($null -ne $item.Missing) { return $item.Missing }
        $where = "$SourceFile ($($item.Field))"
        if ($item.Value -isnot [string]) { return & $unknown $Name $item.Field "$($item.Field) is not text: '$(Format-ITFoundValue $item.Value)'." }
        $text = $item.Value.Trim()
        if (-not $text) { return New-ITFact -Name $Name -Status NotFound -Source $where -Detail $(if ($EmptyText) { "$($item.Field) is empty. $EmptyText" } else { "$($item.Field) is empty." }) }
        if ($Shape -and $text -notmatch $Shape) { return & $unknown $Name $item.Field "$($item.Field) '$(Format-ITFoundValue $text)' is not $ShapeText." }
        New-ITFact -Name $Name -Value $text -Source $where
    }
    $wholeNumber = { param($Value) $Value -is [int] -or $Value -is [long] -or $Value -is [int16] -or $Value -is [byte] }
    $codeFact = {
        param([string] $Name, $Table)
        $item = & $read $Name
        if ($null -ne $item.Missing) { return $item.Missing }
        $known = (@(foreach ($entry in $Table.PSObject.Properties) { "$($entry.Name) $($entry.Value)" })) -join ', '
        if (-not (& $wholeNumber $item.Value)) { return & $unknown $Name $item.Field "$($item.Field) is not a whole number: '$(Format-ITFoundValue $item.Value)' (Microsoft documents $known)." }
        $meaning = Get-ITPropertyValue $Table ([string]$item.Value)
        if ($null -eq $meaning) { return & $unknown $Name $item.Field "$($item.Field) is $($item.Value), which Microsoft does not document (it documents $known)." }
        New-ITFact -Name $Name -Value ([pscustomobject]@{ Code = [int]$item.Value; Text = [string]$meaning }) -Source "$SourceFile ($($item.Field))" -Detail "As Microsoft documents $($item.Field) for AutopilotConfigurationFile.json."
    }

    $tenant = & $textFact 'TenantId' $guid 'a GUID without braces' 'For the registry copy of this value Microsoft documents that blank means the device is not registered with Windows Autopilot.'
    $domain = & $textFact 'TenantDomain' $null $null 'For the registry copy of this value Microsoft documents that blank means the device is not registered with Windows Autopilot.'
    $name = & $textFact 'ProfileName'
    $join = & $codeFact 'JoinMethod' $Catalog.joinMethods
    $forced = & $codeFact 'ForcedEnrollment' $Catalog.forcedEnrollment
    $template = & $textFact 'DeviceNameTemplate'
    $language = & $textFact 'Language'
    $region = & $textFact 'Region'
    $ztd = & $textFact 'ZtdRegistrationId' $guid 'a GUID without braces'
    $device = & $textFact 'EntraDeviceId' $guid 'a GUID without braces'

    # PolicyDownloadDate: UTC, as observed (Microsoft does not document this field).
    $downloaded = $null
    $item = & $read 'PolicyDownloadedUtc'
    if ($null -ne $item.Missing) { $downloaded = $item.Missing }
    else {
        $parsed = [datetime]::MinValue
        $formats = [string[]]@("yyyy-MM-dd'T'HH:mm:ss'Z'", "yyyy-MM-dd'T'HH:mm:ss.FFFFFFF'Z'")
        $styles = [System.Globalization.DateTimeStyles]'AssumeUniversal, AdjustToUniversal'
        if ($item.Value -is [string] -and [datetime]::TryParseExact($item.Value.Trim(), $formats, [cultureinfo]::InvariantCulture, $styles, [ref] $parsed)) {
            $downloaded = New-ITFact -Name 'PolicyDownloadedUtc' -Value ([datetime]::SpecifyKind($parsed, [DateTimeKind]::Utc)) -Source "$SourceFile ($($item.Field))" -Detail 'When the device downloaded this profile, in UTC (observed, not documented). A change to the registration after it is not in the file.'
        }
        else { $downloaded = & $unknown 'PolicyDownloadedUtc' $item.Field "$($item.Field) '$(Format-ITFoundValue $item.Value)' is not a UTC time (yyyy-MM-ddTHH:mm:ssZ)." }
    }

    $explicit = $null
    $item = & $read 'ExplicitAssignment'
    if ($null -ne $item.Missing) { $explicit = $item.Missing }
    elseif ($item.Value -is [bool]) { $explicit = New-ITFact -Name 'ExplicitAssignment' -Value $item.Value -Source "$SourceFile ($($item.Field))" -Detail 'Observed, not documented: whether the profile was assigned to the device (true) rather than the default profile.' }
    else { $explicit = & $unknown 'ExplicitAssignment' $item.Field "$($item.Field) is not true or false: '$(Format-ITFoundValue $item.Value)'." }

    $oobe = $null
    $item = & $read 'OobeConfig'
    if ($null -ne $item.Missing) { $oobe = $item.Missing }
    elseif (-not (& $wholeNumber $item.Value) -or $item.Value -lt 0 -or $item.Value -gt [int]::MaxValue) { $oobe = & $unknown 'OobeConfig' $item.Field "$($item.Field) is not a bit field (a whole number from 0): '$(Format-ITFoundValue $item.Value)'." }
    else {
        # Decoded from cited meanings only (ConvertFrom-ITOobeConfig): Microsoft's bits, then Get-AutopilotDiagnostics
        # 5.6's; any other bit is 'unrecognised bit 0x..' (its problem is recorded once, by the profile settings).
        $decoded = ConvertFrom-ITOobeConfig -Value ([long]$item.Value) -Catalog $Catalog
        $detail = "A bit field: $(Get-ITOobeConfigText -Decoded $decoded). Microsoft documents bits 0x1 to 0x10 (Windows Autopilot troubleshooting FAQ); Get-AutopilotDiagnostics 5.6 (Michael Niehaus) names 0x20 to 0x400."
        $oobe = New-ITFact -Name 'OobeConfig' -Value $decoded -Source "$SourceFile ($($item.Field))" -Detail $detail
    }

    [pscustomobject]@{
        Status              = 'Found'
        Source              = $SourceFile
        Detail              = $null
        Basis               = (Get-ITAutopilotProfileBasis -Catalog $Catalog)
        TenantId            = $tenant
        TenantDomain        = $domain
        ProfileName         = $name
        JoinMethod          = $join
        ForcedEnrollment    = $forced
        DeviceNameTemplate  = $template
        Language            = $language
        Region              = $region
        PolicyDownloadedUtc = $downloaded
        ExplicitAssignment  = $explicit
        ZtdRegistrationId   = $ztd
        EntraDeviceId       = $device
        OobeConfig          = $oobe
    }
}

function New-ITJoinedTenantPart {
    <#
    .SYNOPSIS
        The Joined part when dsregcmd /status was not read: every fact with the part's status and why.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Creates an in-memory object only.')]
    [CmdletBinding()]
    param([Parameter(Mandatory)][string] $Status, [AllowNull()][string] $Source, [AllowNull()][string] $Detail)
    $part = [ordered]@{ Status = $Status; Source = $Source; Detail = $Detail }
    $group = New-ITAutopilotFactGroup -Name 'AzureAdJoined', 'DomainJoined', 'TenantId', 'TenantName' -Status $Status -Source $Source -Detail $Detail
    foreach ($key in $group.Keys) { $part[$key] = $group[$key] }
    [pscustomobject]$part
}

function Get-ITJoinedTenantFact {
    <#
    .SYNOPSIS
        The tenant the device is joined to, from dsregcmd /status (the source the device facts already read for the
        device name).
    .DESCRIPTION
        AzureAdJoined and DomainJoined are YES or NO (Microsoft documents both); TenantId and TenantName come from the
        Tenant Details section, which Microsoft says is displayed only when the device is Microsoft Entra joined or
        hybrid joined (else from the first TenantId in the output). TenantId must be a GUID. A value that is not one of
        these is Unrecognised, with what was found, and a problem. Output that is missing is NotFound; output that could
        not be read is Unreadable; output whose layout or language was not recognised (the source's warning) is
        Unrecognised.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Session, [Parameter(Mandatory)] $Catalog, [Parameter(Mandatory)][AllowEmptyCollection()] $Problems)
    $settings = $Catalog.dsregcmd
    $name = [string]$Catalog.sources.dsregcmd
    $data = Get-ITSourceData -Session $Session -Name $name
    $status = @(Get-ITSourceStatus -Session $Session -Name $name)[0]
    $source = $(if (@($status.Files).Count) { [string]$status.Files[0] } else { $null })
    $errors = @($status.Errors)
    foreach ($text in $errors) { Add-ITFactProblem -List $Problems -Area 'Autopilot' -Source $name -Message $text }
    if ($errors.Count) { return New-ITJoinedTenantPart -Status Unreadable -Source $source -Detail "dsregcmd /status could not be read: $(Format-ITFoundValue ($errors -join '; ') 300)" }
    if (-not $status.Present) { return New-ITJoinedTenantPart -Status NotFound -Source $null -Detail 'The package has no dsregcmd /status output.' }
    $values = Get-ITPropertyValue $data 'Values'
    $sections = Get-ITPropertyValue $data 'Sections'
    if ($null -eq $values -or $values.Count -eq 0) {
        $detail = "dsregcmd /status ($source) has no setting this module recognises$(if (@($status.Warnings).Count) { ": $(Format-ITFoundValue (@($status.Warnings)[0]) 300)" } else { '.' })"
        return New-ITJoinedTenantPart -Status Unrecognised -Source $source -Detail $detail
    }
    $unknown = {
        param([string] $FactName, [string] $Text)
        Add-ITFactProblem -List $Problems -Area 'Autopilot' -Source "$source ($FactName)" -Message $Text -Kind Unrecognised
        New-ITFact -Name $FactName -Status Unrecognised -Source $source -Detail $Text
    }
    $yesNo = {
        param([string] $FactName, [string] $Label)
        if (-not $values.Contains($Label)) { return New-ITFact -Name $FactName -Status NotFound -Source $source -Detail "dsregcmd /status has no $Label." }
        $text = [string]$values[$Label]
        if ($text -ceq $settings.yes) { return New-ITFact -Name $FactName -Value $true -Source "$source ($Label)" }
        if ($text -ceq $settings.no) { return New-ITFact -Name $FactName -Value $false -Source "$source ($Label)" }
        & $unknown $FactName "$Label '$(Format-ITFoundValue $text)' is not YES or NO."
    }
    $joinedFact = & $yesNo 'AzureAdJoined' $settings.joined
    $domainFact = & $yesNo 'DomainJoined' $settings.domainJoined
    # The tenant: from the Tenant Details section when there is one, else the first TenantId in the output.
    $tenantSection = $null
    if ($null -ne $sections -and $sections.Contains($settings.tenantSection)) { $tenantSection = $sections[$settings.tenantSection] }
    $lookup = {
        param([string] $Label)
        if ($null -ne $tenantSection -and $tenantSection.Contains($Label)) { return [pscustomobject]@{ Found = $true; Value = [string]$tenantSection[$Label] } }
        if ($values.Contains($Label)) { return [pscustomobject]@{ Found = $true; Value = [string]$values[$Label] } }
        [pscustomobject]@{ Found = $false; Value = $null }
    }
    $notJoined = $(if ($joinedFact.Status -eq 'Found' -and -not $joinedFact.Value) { " dsregcmd /status says $($settings.joined) $($settings.no): Microsoft says the tenant details are displayed only when the device is Microsoft Entra joined or hybrid joined." } else { '' })
    $tenantFact = $null
    $found = & $lookup $settings.tenantId
    if (-not $found.Found -or -not $found.Value.Trim()) { $tenantFact = New-ITFact -Name 'TenantId' -Status NotFound -Source $source -Detail "dsregcmd /status gives no $($settings.tenantId).$notJoined" }
    elseif ($found.Value.Trim() -notmatch '^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$') { $tenantFact = & $unknown 'TenantId' "$($settings.tenantId) '$(Format-ITFoundValue $found.Value)' is not a GUID." }
    else { $tenantFact = New-ITFact -Name 'TenantId' -Value $found.Value.Trim() -Source "$source ($($settings.tenantId))" }
    $found = & $lookup $settings.tenantName
    $nameFact = $(if ($found.Found -and $found.Value.Trim()) { New-ITFact -Name 'TenantName' -Value $found.Value.Trim() -Source "$source ($($settings.tenantName))" }
        else { New-ITFact -Name 'TenantName' -Status NotFound -Source $source -Detail "dsregcmd /status gives no $($settings.tenantName).$notJoined" })
    [pscustomobject]@{
        Status        = 'Found'
        Source        = $source
        Detail        = $null
        AzureAdJoined = $joinedFact
        DomainJoined  = $domainFact
        TenantId      = $tenantFact
        TenantName    = $nameFact
    }
}

function Compare-ITAutopilotTenant {
    <#
    .SYNOPSIS
        Compares the tenant of the Autopilot profile with the tenant the device is joined to.
    .DESCRIPTION
        State is Match (the same GUID), Differ (two different GUIDs) or CannotTell, when either side is missing, not
        read or not recognised: Reason then says which side and why. GUIDs are compared as GUIDs, so case does not
        matter. The tenant names are not compared: dsregcmd's TenantName is the tenant's display name and the profile's
        CloudAssignedTenantDomain a domain, which differ in a healthy device.
    #>
    [CmdletBinding()]
    param([AllowNull()] $AutopilotProfile, [AllowNull()] $Joined)
    $profileTenant = Get-ITPropertyValue $AutopilotProfile 'TenantId'
    $profileDomain = Get-ITPropertyValue $AutopilotProfile 'TenantDomain'
    $joinedTenant = Get-ITPropertyValue $Joined 'TenantId'
    $joinedName = Get-ITPropertyValue $Joined 'TenantName'
    $valueOf = { param($Fact) if ([string](Get-ITPropertyValue $Fact 'Status') -eq 'Found') { [string](Get-ITPropertyValue $Fact 'Value') } }
    $result = [pscustomobject]@{
        State               = 'CannotTell'
        Reason              = $null
        ProfileTenantId     = & $valueOf $profileTenant
        ProfileTenantDomain = & $valueOf $profileDomain
        JoinedTenantId      = & $valueOf $joinedTenant
        JoinedTenantName    = & $valueOf $joinedName
    }
    $why = { param($Fact, [string] $Fallback) $detail = [string](Get-ITPropertyValue $Fact 'Detail'); if ($detail) { $detail } else { $Fallback } }
    if (-not $result.ProfileTenantId) {
        $result.Reason = "The Autopilot profile's tenant is not known: $(& $why $profileTenant 'the profile was not read.')"
        return $result
    }
    if (-not $result.JoinedTenantId) {
        $joinedState = Get-ITPropertyValue $Joined 'AzureAdJoined'
        if ([string](Get-ITPropertyValue $joinedState 'Status') -eq 'Found' -and (Get-ITPropertyValue $joinedState 'Value') -eq $false) {
            $result.Reason = 'The device is not joined to Microsoft Entra ID (dsregcmd /status: AzureAdJoined NO), so there is no joined tenant to compare with the profile''s.'
        }
        else { $result.Reason = "The tenant the device is joined to is not known: $(& $why $joinedTenant 'dsregcmd /status was not read.')" }
        return $result
    }
    if ([guid]$result.ProfileTenantId -eq [guid]$result.JoinedTenantId) {
        $result.State = 'Match'
        $result.Reason = 'The Autopilot profile names the tenant the device is joined to.'
    }
    else {
        $result.State = 'Differ'
        $result.Reason = "The Autopilot profile names the tenant $($result.ProfileTenantId)$(if ($result.ProfileTenantDomain) { " ($($result.ProfileTenantDomain))" }), and dsregcmd /status shows the device joined to $($result.JoinedTenantId)$(if ($result.JoinedTenantName) { " ($($result.JoinedTenantName))" })."
    }
    $result
}

function New-ITTpmSection {
    <#
    .SYNOPSIS
        One IsReady section of the TPM part (storage or attestation): its result code, Ready and Bits.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Creates an in-memory object only.')]
    [CmdletBinding()]
    param([Parameter(Mandatory)][string] $Status, [AllowNull()][string] $Source, [AllowNull()][string] $Detail)
    $section = New-ITAutopilotFactGroup -Name 'Result', 'Ready', 'Bits' -Status $Status -Source $Source -Detail $Detail
    $section['Reasons'] = @()
    [pscustomobject]$section
}

function New-ITTpmPart {
    <#
    .SYNOPSIS
        The TPM part when TpmHliInfo_Output.txt was not read (or not recognised): every fact with the part's status.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Creates an in-memory object only.')]
    [CmdletBinding()]
    param([Parameter(Mandatory)][string] $Status, [AllowNull()][string] $Source, [AllowNull()][string] $Detail)
    $part = [ordered]@{ Status = $Status; Source = $Source; Detail = $Detail }
    $group = New-ITAutopilotFactGroup -Name 'WrittenAt', 'VersionResult', 'Version', 'Manufacturer', 'VendorId', 'UefiPresent' -Status $Status -Source $Source -Detail $Detail
    foreach ($key in $group.Keys) { $part[$key] = $group[$key] }
    $part['Storage'] = New-ITTpmSection -Status $Status -Source $Source -Detail $Detail
    $part['Attestation'] = New-ITTpmSection -Status $Status -Source $Source -Detail $Detail
    [pscustomobject]$part
}

function ConvertFrom-ITTpmHliInfo {
    <#
    .SYNOPSIS
        The facts of TpmHliInfo_Output.txt, the TPM state MdmDiagnosticsTool writes.
    .DESCRIPTION
        The layout is observed, not documented: a time line (yyyy-MM-ddTHH:mm:ss, no time zone), then 'Label: value'
        lines: TpmHLI GetVersion result, TpmHLI Version, Manufacturer, VendorId, Uefi Is Present, then two sections, each
        started by its result line ('TpmHLI IsReady for Storage result', 'TpmHLI IsReady for Attestation result') and
        followed by Ready and Bits. Ready and Bits belong to the section above them, so the file is read by section, not
        by label alone. Labels are matched ordinally, as observed.

        Facts: WrittenAt (the time line as written: device time, zone not recorded), VersionResult, Version (a number
        such as 2.0), Manufacturer, VendorId, UefiPresent (Yes or No), and per section Result (0x and 8 hex digits),
        Ready (True or False), Bits (0x and hex digits, shown, not decoded) and Reasons: the indented "-<Name>: <text>"
        lines that follow Bits (observed: "-NoValidEkCert: No valid EK cert found" under an attestation section with
        Ready False and Bits 0x...2), each Name, Text and Line, shown as written and not interpreted; such a line
        anywhere else is a problem. Ready True with a result other than
        0x00000000 is NotDetermined: the call failed, so readiness cannot be told. A missing line is NotFound. A value
        not in these forms, a label not known, a Ready or Bits outside a section and a label given twice are
        Unrecognised with what was found and the line number, and a problem; the rest of the file is still read. An
        empty file, or one with no label this module knows, is Unrecognised as a whole.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', 'Problems', Justification = 'Used inside the script blocks, which the rule does not follow.')]
    [CmdletBinding()]
    param(
        [AllowNull()][AllowEmptyString()][string] $Text,
        [AllowNull()][string] $SourceFile,
        [Parameter(Mandatory)] $Catalog,
        [Parameter(Mandatory)][AllowEmptyCollection()] $Problems
    )
    if (-not $SourceFile) { $SourceFile = 'TpmHliInfo_Output.txt' }
    $leaf = $SourceFile.Replace('\', '/').Split('/')[-1]
    $problem = {
        param([string] $Message)
        Add-ITFactProblem -List $Problems -Area 'Autopilot' -Source $SourceFile -Message $Message -Kind Unrecognised
    }
    if ([string]::IsNullOrWhiteSpace($Text) -or $Text.Replace([string][char]0, '').Trim().Length -eq 0) {
        $detail = "$leaf is empty."
        & $problem $detail
        return New-ITTpmPart -Status Unrecognised -Source $SourceFile -Detail $detail
    }
    if ($Text.IndexOf([char]0) -ge 0) {
        $detail = "$leaf holds NUL characters, so it may be UTF-16 without a byte order mark; it is not read. It starts: '$(Format-ITFoundValue (($Text.Replace([string][char]0, '').Trim() -split '\r?\n')[0] -replace '[\x00-\x1f]', ''))'."
        & $problem $detail
        return New-ITTpmPart -Status Unrecognised -Source $SourceFile -Detail $detail
    }
    $settings = $Catalog.tpm
    # Labels are matched ordinally, as written (a PowerShell hashtable would ignore case).
    $labels = {
        param($Table)
        $map = New-Object 'System.Collections.Generic.Dictionary[string,string]' ([System.StringComparer]::Ordinal)
        foreach ($entry in $Table.PSObject.Properties) { $map[[string]$entry.Name] = [string]$entry.Value }
        , $map
    }
    $top = & $labels $settings.top
    $starts = & $labels $settings.sections
    $inside = & $labels $settings.sectionFields
    # Found values: key 'Top.<field>' or '<section>.<field>', each { Value; Line; Text }.
    $found = @{}
    $section = $null
    $reasons = @{}
    $known = 0
    $written = $null
    $lines = $Text -split '\r?\n'
    $first = $true
    for ($index = 0; $index -lt $lines.Count; $index++) {
        $line = $lines[$index].Trim()
        $number = $index + 1
        if (-not $line) { continue }
        $shown = Format-ITFoundValue ($line -replace '[\x00-\x1f]', '')
        if ($first) {
            $first = $false
            if ($line -match '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}$') { $written = [pscustomobject]@{ Value = $line; Line = $number }; continue }
        }
        # Observed: indented "-<Name>: <text>" lines after a section's Bits name the reasons it is not ready.
        $reason = [regex]::Match($lines[$index], '^\s+-(?<name>[A-Za-z][A-Za-z0-9]*)\s*:\s*(?<text>.+)$')
        if ($reason.Success) {
            if ($null -eq $section -or -not $found.ContainsKey("$section.Bits")) { & $problem "Line $number of $leaf ('$shown') names a reason outside the Bits of an IsReady section, so it is not read."; continue }
            if (-not $reasons.ContainsKey($section)) { $reasons[$section] = New-Object 'System.Collections.Generic.List[object]' }
            $reasons[$section].Add([pscustomobject]@{ Name = $reason.Groups['name'].Value; Text = $reason.Groups['text'].Value.Trim(); Line = $number })
            continue
        }
        $match = [regex]::Match($line, '^(?<label>[^:]+?)\s*:\s*(?<value>.*)$')
        if (-not $match.Success) { & $problem "Line $number of $leaf is not 'Label: value': '$shown'."; continue }
        $label = $match.Groups['label'].Value
        $value = $match.Groups['value'].Value.Trim()
        $key = $null
        if ($top.ContainsKey($label)) { $key = "Top.$($top[$label])" }
        elseif ($starts.ContainsKey($label)) { $section = $starts[$label]; $key = "$section.Result" }
        elseif ($inside.ContainsKey($label)) {
            if ($null -eq $section) { & $problem "Line $number of $leaf ('$shown') is outside an IsReady section, so it is not read."; continue }
            $key = "$section.$($inside[$label])"
        }
        else { & $problem "Line $number of $leaf has a label this module does not know: '$shown'."; continue }
        if ($found.ContainsKey($key)) { & $problem "Line $number of $leaf gives $label again ('$shown'); the first (line $($found[$key].Line)) is read."; continue }
        $found[$key] = [pscustomobject]@{ Value = $value; Line = $number; Text = $line }
        $known++
    }
    if ($known -eq 0) {
        $start = Format-ITFoundValue (($Text.Trim() -split '\r?\n')[0] -replace '[\x00-\x1f]', '')
        $detail = "$leaf holds no line this module recognises. It starts: '$start'."
        & $problem $detail
        return New-ITTpmPart -Status Unrecognised -Source $SourceFile -Detail $detail
    }

    $fact = {
        param([string] $Name, [string] $Key, [string] $Label, [string] $Shape, [string] $ShapeText)
        $item = $found[$Key]
        if ($null -eq $item) { return New-ITFact -Name $Name -Status NotFound -Source $SourceFile -Detail "$leaf has no '$Label' line." }
        $where = "$SourceFile, line $($item.Line)"
        if (-not $item.Value) { return New-ITFact -Name $Name -Status NotFound -Source $where -Detail "'$Label' is empty." }
        if ($Shape -and $item.Value -cnotmatch $Shape) {
            $text = "'$Label' on line $($item.Line) is '$(Format-ITFoundValue $item.Value)', not $ShapeText."
            & $problem $text
            return New-ITFact -Name $Name -Status Unrecognised -Source $where -Detail $text
        }
        New-ITFact -Name $Name -Value $item.Value -Source $where
    }
    $boolFact = {
        param([string] $Name, [string] $Key, [string] $Label, [string] $Yes, [string] $No)
        $base = & $fact $Name $Key $Label
        if ($base.Status -ne 'Found') { return $base }
        if ([string]$base.Value -ceq $Yes) { return New-ITFact -Name $Name -Value $true -Source $base.Source }
        if ([string]$base.Value -ceq $No) { return New-ITFact -Name $Name -Value $false -Source $base.Source }
        $text = "'$Label' on line $($found[$Key].Line) is '$(Format-ITFoundValue $base.Value)', not $Yes or $No."
        & $problem $text
        New-ITFact -Name $Name -Status Unrecognised -Source $base.Source -Detail $text
    }
    $hresult = '^0x[0-9A-Fa-f]{8}$'
    $sectionOf = {
        param([string] $Section, [string] $Label)
        $result = & $fact 'Result' "$Section.Result" $Label $hresult 'an HRESULT (0x and 8 hex digits)'
        $ready = & $boolFact 'Ready' "$Section.Ready" "Ready ($Section)" 'True' 'False'
        $bits = & $fact 'Bits' "$Section.Bits" "Bits ($Section)" '^0x[0-9A-Fa-f]+$' 'a hex number (0x and hex digits)'
        if ($bits.Status -eq 'Found') { $bits.Detail = 'Shown as written; Microsoft does not document these bits in this output, so they are not decoded.' }
        if ($result.Status -eq 'Found' -and [string]$result.Value -ne '0x00000000' -and $ready.Status -eq 'Found') {
            if ($ready.Value) { $ready = New-ITFact -Name 'Ready' -Status NotDetermined -Source $ready.Source -Detail "Ready is True, but the IsReady call returned $($result.Value), so whether the TPM is ready cannot be told." }
            else { $ready.Detail = "The IsReady call returned $($result.Value)." }
        }
        [pscustomobject]@{ Result = $result; Ready = $ready; Bits = $bits; Reasons = @(if ($reasons.ContainsKey($Section)) { $reasons[$Section].ToArray() }) }
    }

    $versionResult = & $fact 'VersionResult' 'Top.VersionResult' 'TpmHLI GetVersion result' $hresult 'an HRESULT (0x and 8 hex digits)'
    $version = & $fact 'Version' 'Top.Version' 'TpmHLI Version' '^\d+\.\d+$' 'a version number such as 2.0'
    if ($version.Status -eq 'NotFound' -and $versionResult.Status -eq 'Found' -and [string]$versionResult.Value -ne '0x00000000') { $version.Detail = "$($version.Detail) TpmHLI GetVersion returned $($versionResult.Value)." }
    $manufacturer = & $fact 'Manufacturer' 'Top.Manufacturer' 'Manufacturer'
    $vendor = & $fact 'VendorId' 'Top.VendorId' 'VendorId'
    $uefi = & $boolFact 'UefiPresent' 'Top.UefiPresent' 'Uefi Is Present' 'Yes' 'No'
    $writtenAt = $(if ($null -ne $written) { New-ITFact -Name 'WrittenAt' -Value $written.Value -Source "$SourceFile, line $($written.Line)" -Detail 'As MdmDiagnosticsTool wrote it: device time, without a time zone.' }
        else {
            $firstLine = Format-ITFoundValue ((@($lines | Where-Object { $_.Trim() }) | Select-Object -First 1) -replace '[\x00-\x1f]', '')
            $text = "The first line of $leaf is not a time (yyyy-MM-ddTHH:mm:ss): '$firstLine'."
            & $problem $text
            New-ITFact -Name 'WrittenAt' -Status Unrecognised -Source $SourceFile -Detail $text
        })
    [pscustomobject]@{
        Status        = 'Found'
        Source        = $SourceFile
        Detail        = 'The layout of this file is observed in packages; Microsoft does not document it.'
        WrittenAt     = $writtenAt
        VersionResult = $versionResult
        Version       = $version
        Manufacturer  = $manufacturer
        VendorId      = $vendor
        UefiPresent   = $uefi
        Storage       = & $sectionOf 'Storage' 'TpmHLI IsReady for Storage result'
        Attestation   = & $sectionOf 'Attestation' 'TpmHLI IsReady for Attestation result'
    }
}

function Get-ITAttestationNeed {
    <#
    .SYNOPSIS
        Whether the device's Autopilot profile needs TPM attestation: Found true when the profile uses it, else
        NotDetermined, with why; false only when the device holds no Autopilot profile.
    .DESCRIPTION
        Self-deploying mode and pre-provisioning need TPM 2.0 attestation (Microsoft). Microsoft documents no field of
        the profile that names the deployment mode. Found true when the profile's CloudAssignedOobeConfig sets bit 0x20
        (TPM attestation) or 0x80 (AAD TPM Required), as Get-AutopilotDiagnostics 5.6 decodes them
        (DeploymentType.Profile.UsesTpmAttestation). Otherwise NotDetermined: with those bits clear, whether the profile
        allows pre-provisioning, whose technician flow needs attestation, cannot be told; with no profile read, nothing
        can be told. False when the run shows no Autopilot profile (DeploymentType.Run NotAutopilot or
        DevicePreparation): self-deploying mode and pre-provisioning are modes of the Autopilot profile.
    #>
    [CmdletBinding()]
    param([AllowNull()] $DeploymentType, [Parameter(Mandatory)] $Catalog)
    $uses = Get-ITPropertyValue (Get-ITPropertyValue $DeploymentType 'Profile') 'UsesTpmAttestation'
    $status = [string](Get-ITPropertyValue $uses 'Status')
    $source = [string](Get-ITPropertyValue $uses 'Source')
    $because = [string](Get-ITPropertyValue $uses 'Detail')
    if ($status -eq 'Found' -and (Get-ITPropertyValue $uses 'Value') -eq $true) {
        return New-ITFact -Name 'AttestationNeeded' -Value $true -Source $source -Detail "$because $($Catalog.attestation.needs)"
    }
    $run = Get-ITPropertyValue $DeploymentType 'Run'
    if ([string](Get-ITPropertyValue $run 'Value') -in 'NotAutopilot', 'DevicePreparation') {
        return New-ITFact -Name 'AttestationNeeded' -Value $false -Detail "The device holds no Windows Autopilot profile ($(Get-ITPropertyValue $run 'Text')), and self-deploying mode and pre-provisioning are modes of the Autopilot profile, so this deployment did not need TPM attestation. It would if the device were registered and deployed with one of them later."
    }
    $detail = "$($Catalog.attestation.needs) Whether this device's Autopilot profile uses self-deploying mode or pre-provisioning, which need attestation, cannot be told from the package"
    if ($status -eq 'Found') { $detail += ": $because Whether the profile allows pre-provisioning, whose technician flow needs attestation, is not in any documented field of the profile." }
    elseif ($because) { $detail += ": Microsoft documents no field of the profile that names its deployment mode. $because" }
    else { $detail += ': the profile was not read, and Microsoft documents no field of the profile that names its deployment mode.' }
    New-ITFact -Name 'AttestationNeeded' -Status NotDetermined -Source $(if ($source) { $source }) -Detail $detail
}

function Get-ITTpmAttestationGap {
    <#
    .SYNOPSIS
        Why the TPM part says the device cannot do Autopilot's TPM attestation, one reason per string written; nothing
        when it does not say so (call it inside @()).
    .DESCRIPTION
        Only what the file states counts: attestation Ready False, a TPM version read that is not the required version
        (2.0), or Uefi Is Present No. A value that is missing, not recognised or not determined gives no reason.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] $Tpm, [string] $RequiredVersion = '2.0')
    $reasons = New-Object 'System.Collections.Generic.List[string]'
    if ([string](Get-ITPropertyValue $Tpm 'Status') -ne 'Found') { return }
    $found = { param($Fact) [string](Get-ITPropertyValue $Fact 'Status') -eq 'Found' }
    $attestation = Get-ITPropertyValue $Tpm 'Attestation'
    $ready = Get-ITPropertyValue $attestation 'Ready'
    if ((& $found $ready) -and (Get-ITPropertyValue $ready 'Value') -is [bool] -and -not (Get-ITPropertyValue $ready 'Value')) {
        $result = Get-ITPropertyValue $attestation 'Result'
        $code = $(if (& $found $result) { " (result $(Get-ITPropertyValue $result 'Value'))" } else { '' })
        $named = @(foreach ($item in @(Get-ITPropertyList $attestation 'Reasons')) { "$(Get-ITPropertyValue $item 'Name') ($(Get-ITPropertyValue $item 'Text'))" })
        $reasons.Add("TpmHLI IsReady for Attestation gives Ready False$code$(if ($named.Count) { ", naming " + ($named -join ', ') } else { '' }).")
    }
    $version = Get-ITPropertyValue $Tpm 'Version'
    if ((& $found $version) -and [string](Get-ITPropertyValue $version 'Value') -ne $RequiredVersion) { $reasons.Add("The TPM is version $(Get-ITPropertyValue $version 'Value'), not $RequiredVersion.") }
    $uefi = Get-ITPropertyValue $Tpm 'UefiPresent'
    if ((& $found $uefi) -and (Get-ITPropertyValue $uefi 'Value') -is [bool] -and -not (Get-ITPropertyValue $uefi 'Value')) { $reasons.Add('Uefi Is Present is No: the firmware is not UEFI.') }
    $reasons.ToArray()
}

function New-ITAutopilotEvidence {
    <#
    .SYNOPSIS
        One evidence item of an Autopilot fact finding (IntuneTroubleshooter.Evidence): a file, its line when known, and
        an excerpt. No time: it is a snapshot taken during the collection.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Creates an in-memory object only.')]
    [CmdletBinding()]
    param([AllowNull()][string] $SourceFile, $Record, [Parameter(Mandatory)][AllowEmptyString()][string] $Excerpt)
    [pscustomobject]@{
        PSTypeName    = 'IntuneTroubleshooter.Evidence'
        SourceFile    = $SourceFile
        Record        = $Record
        Timestamp     = $null
        TimeBasis     = $null
        EventId       = $null
        CorrelationId = $null
        Excerpt       = Format-ITFoundValue $Excerpt 300
    }
}

function New-ITTenantMismatchFinding {
    <#
    .SYNOPSIS
        The fact finding for an Autopilot profile whose tenant differs from the tenant the device is joined to, or
        nothing when the comparison is not Differ.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Creates an in-memory object only.')]
    [CmdletBinding()]
    param([AllowNull()] $Comparison, [AllowNull()] $AutopilotProfile, [AllowNull()] $Joined, [Parameter(Mandatory)] $Catalog)
    if ([string](Get-ITPropertyValue $Comparison 'State') -ne 'Differ') { return }
    $rule = $Catalog.findings.tenantMismatch
    $downloaded = Get-ITPropertyValue $AutopilotProfile 'PolicyDownloadedUtc'
    $when = $(if ([string](Get-ITPropertyValue $downloaded 'Status') -eq 'Found') { ' on ' + ([datetime](Get-ITPropertyValue $downloaded 'Value')).ToString('yyyy-MM-dd HH:mm', [cultureinfo]::InvariantCulture) + ' UTC' } else { '' })
    $profileName = $(if ($Comparison.ProfileTenantDomain) { "$($Comparison.ProfileTenantDomain) ($($Comparison.ProfileTenantId))" } else { $Comparison.ProfileTenantId })
    $joinedName = $(if ($Comparison.JoinedTenantName) { "$($Comparison.JoinedTenantName) ($($Comparison.JoinedTenantId))" } else { $Comparison.JoinedTenantId })
    $evidence = @(
        New-ITAutopilotEvidence -SourceFile ([string](Get-ITPropertyValue $AutopilotProfile 'Source')) -Record $null -Excerpt "CloudAssignedTenantId: $($Comparison.ProfileTenantId); CloudAssignedTenantDomain: $(if ($Comparison.ProfileTenantDomain) { $Comparison.ProfileTenantDomain } else { '(not given)' })"
        New-ITAutopilotEvidence -SourceFile ([string](Get-ITPropertyValue $Joined 'Source')) -Record $null -Excerpt "TenantId : $($Comparison.JoinedTenantId); TenantName : $(if ($Comparison.JoinedTenantName) { $Comparison.JoinedTenantName } else { '(not given)' })"
    )
    [pscustomobject]@{
        PSTypeName  = 'IntuneTroubleshooter.FactFinding'
        Id          = [string]$rule.id
        Category    = 'Autopilot'
        Title       = [string]$rule.title
        Severity    = [string]$rule.severity
        Confidence  = [string]$rule.confidence
        Summary     = "The Autopilot profile the device downloaded$when names the tenant $profileName, but dsregcmd /status shows the device joined to $joinedName."
        Cause       = [string]$rule.cause
        Mark        = [string]$rule.mark
        Evidence    = $evidence
        References  = @($rule.references)
        Subject     = [string]$rule.subject
        InstanceKey = 'Autopilot/TenantMismatch'
        Problem     = New-ITFindingProblem ([string]$rule.title)
        ErrorCode   = $null
    }
}

function New-ITTpmAttestationFinding {
    <#
    .SYNOPSIS
        The fact finding for a TPM that the package says cannot do Autopilot's TPM attestation, or nothing.
    .DESCRIPTION
        Made when Get-ITTpmAttestationGap gives a reason. When the profile uses TPM attestation (AttestationNeeded Found
        true, from Get-AutopilotDiagnostics 5.6's bits) the severity is neededSeverity (High) and the confidence
        neededConfidence (High confidence), with the profile as a second evidence item; otherwise whether the profile
        needs attestation cannot be told, the summary says so, and the confidence is Possible. When the device holds no
        Autopilot profile (AttestationNeeded Found false) the severity is notNeededSeverity (Low).
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Creates an in-memory object only.')]
    [CmdletBinding()]
    param([AllowNull()] $Tpm, [Parameter(Mandatory)] $Catalog)
    $reasons = @(Get-ITTpmAttestationGap -Tpm $Tpm -RequiredVersion ([string]$Catalog.tpm.requiredVersion))
    if ($reasons.Count -eq 0) { return }
    $rule = $Catalog.findings.tpmAttestation
    $need = Get-ITPropertyValue $Tpm 'AttestationNeeded'
    $attestation = Get-ITPropertyValue $Tpm 'Attestation'
    $parts = New-Object 'System.Collections.Generic.List[string]'
    foreach ($name in 'Result', 'Ready', 'Bits') {
        $fact = Get-ITPropertyValue $attestation $name
        if ([string](Get-ITPropertyValue $fact 'Status') -eq 'Found') { $parts.Add("$(if ($name -eq 'Result') { 'TpmHLI IsReady for Attestation result' } else { $name }): $(Get-ITPropertyValue $fact 'Value')") }
    }
    foreach ($item in @(Get-ITPropertyList $attestation 'Reasons')) { $parts.Add("-$(Get-ITPropertyValue $item 'Name'): $(Get-ITPropertyValue $item 'Text')") }
    foreach ($name in 'Version', 'UefiPresent') {
        $fact = Get-ITPropertyValue $Tpm $name
        if ([string](Get-ITPropertyValue $fact 'Status') -eq 'Found') { $parts.Add("$(if ($name -eq 'Version') { 'TpmHLI Version' } else { 'Uefi Is Present' }): $(if ($name -eq 'UefiPresent') { if (Get-ITPropertyValue $fact 'Value') { 'Yes' } else { 'No' } } else { Get-ITPropertyValue $fact 'Value' })") }
    }
    $ready = Get-ITPropertyValue $attestation 'Ready'
    $line = [regex]::Match([string](Get-ITPropertyValue $ready 'Source'), ', line (\d+)$')
    # The cause says what attestation is needed for; the summary keeps only why the profile needs it, or why that
    # cannot be told. A profile that uses TPM attestation (decoder bits) raises the severity and the confidence.
    $needed = [string](Get-ITPropertyValue $need 'Status') -eq 'Found' -and (Get-ITPropertyValue $need 'Value') -eq $true
    $needText = ([string](Get-ITPropertyValue $need 'Detail')).Replace([string]$Catalog.attestation.needs, '').Trim()
    if (-not $needText) { $needText = 'Whether this device''s Autopilot profile uses self-deploying mode or pre-provisioning, which need TPM attestation, cannot be told from the package.' }
    if ($needed) { $needText = "The device's Autopilot profile uses TPM attestation: $needText" }
    $notNeeded = [string](Get-ITPropertyValue $need 'Status') -eq 'Found' -and (Get-ITPropertyValue $need 'Value') -eq $false
    $evidence = New-Object 'System.Collections.Generic.List[object]'
    $evidence.Add((New-ITAutopilotEvidence -SourceFile ([string](Get-ITPropertyValue $Tpm 'Source')) -Record $(if ($line.Success) { [int]$line.Groups[1].Value }) -Excerpt ($parts -join '; ')))
    if ($needed) { $evidence.Add((New-ITAutopilotEvidence -SourceFile ([string](Get-ITPropertyValue $need 'Source')) -Record $null -Excerpt ([string](Get-ITPropertyValue $need 'Detail')).Replace([string]$Catalog.attestation.needs, '').Trim())) }
    [pscustomobject]@{
        PSTypeName  = 'IntuneTroubleshooter.FactFinding'
        Id          = [string]$rule.id
        Category    = 'Autopilot'
        Title       = [string]$rule.title
        Severity    = $(if ($needed) { [string]$rule.neededSeverity } elseif ($notNeeded) { [string]$rule.notNeededSeverity } else { [string]$rule.severity })
        Confidence  = $(if ($needed) { [string]$rule.neededConfidence } else { [string]$rule.confidence })
        Summary     = "$($reasons -join ' ') $needText"
        Cause       = [string]$rule.cause
        Mark        = [string]$rule.mark
        Evidence    = $evidence.ToArray()
        References  = @($Catalog.attestation.references)
        Subject     = [string]$rule.subject
        InstanceKey = 'Autopilot/TpmAttestation'
        Problem     = New-ITFindingProblem ([string]$rule.title)
        ErrorCode   = $null
    }
}

function New-ITDeviceHashPart {
    <#
    .SYNOPSIS
        The HardwareHash part when DeviceHash_<device>.csv was not read (or not recognised): every fact with the
        part's status.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Creates an in-memory object only.')]
    [CmdletBinding()]
    param([Parameter(Mandatory)][string] $Status, [AllowNull()][string] $Source, [AllowNull()][string] $Detail)
    $part = [ordered]@{ Status = $Status; Source = $Source; Detail = $Detail; OtherFiles = [string[]]@() }
    $group = New-ITAutopilotFactGroup -Name 'SerialNumber', 'ProductId', 'Hash' -Status $Status -Source $Source -Detail $Detail
    foreach ($key in $group.Keys) { $part[$key] = $group[$key] }
    $part['ExtraColumns'] = [string[]]@()
    [pscustomobject]$part
}

function Split-ITCsvLine {
    <#
    .SYNOPSIS
        The fields of one CSV line (RFC 4180: commas, fields in double quotes with "" for a quote), or nothing when its
        quotes do not close.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param([Parameter(Mandatory)][AllowEmptyString()][string] $Line)
    $fields = New-Object 'System.Collections.Generic.List[string]'
    $builder = New-Object System.Text.StringBuilder
    $quoted = $false
    $index = 0
    while ($index -lt $Line.Length) {
        $char = $Line[$index]
        if ($quoted) {
            if ($char -eq '"') {
                if ($index + 1 -lt $Line.Length -and $Line[$index + 1] -eq '"') { $null = $builder.Append('"'); $index += 2; continue }
                $quoted = $false
            }
            else { $null = $builder.Append($char) }
        }
        elseif ($char -eq '"' -and $builder.Length -eq 0) { $quoted = $true }
        elseif ($char -eq ',') { $fields.Add($builder.ToString()); $null = $builder.Clear() }
        else { $null = $builder.Append($char) }
        $index++
    }
    if ($quoted) { return $null }
    $fields.Add($builder.ToString())
    , [string[]]$fields.ToArray()
}

function ConvertFrom-ITDeviceHashCsv {
    <#
    .SYNOPSIS
        The serial number, Windows product ID and hardware hash in DeviceHash_<device>.csv.
    .DESCRIPTION
        The file is Autopilot's import format as MdmDiagnosticsTool writes it: a header 'Device Serial Number,Windows
        Product ID,Hardware Hash' (hashHeader in Data/Facts/Autopilot.json) and one row for the device. Columns are found
        by name in the header (ordinal). A header without the three columns, a row whose fields do not match the header,
        quotes that do not close, or a file with no row is Unrecognised as a whole. Columns beyond the three are listed
        in ExtraColumns, and a problem of kind Unrecognised says so; the three are still read. More than one row is
        NotDetermined: which row is this device's cannot be told, so none is shown (the rows' serial numbers are named).
        An empty product ID is NotFound. A hash that is not base64 is Unrecognised.

        The hash is sensitive (anyone holding it can import the device into an Autopilot tenant): it is kept only in the
        Hash fact's Value, for the HTML report, and is never quoted in a detail, a problem or a note (only its length and
        the position of a character that is not base64).
    #>
    [CmdletBinding()]
    param(
        [AllowNull()][AllowEmptyString()][string] $Text,
        [AllowNull()][string] $SourceFile,
        [Parameter(Mandatory)] $Catalog,
        [Parameter(Mandatory)][AllowEmptyCollection()] $Problems
    )
    if (-not $SourceFile) { $SourceFile = 'DeviceHash.csv' }
    $leaf = $SourceFile.Replace('\', '/').Split('/')[-1]
    $whole = {
        param([string] $Status, [string] $Message)
        Add-ITFactProblem -List $Problems -Area 'Autopilot' -Source $SourceFile -Message $Message -Kind Unrecognised
        New-ITDeviceHashPart -Status $Status -Source $SourceFile -Detail $Message
    }
    if ([string]::IsNullOrWhiteSpace($Text) -or $Text.Replace([string][char]0, '').Trim().Length -eq 0) { return & $whole 'Unrecognised' "$leaf is empty." }
    # Its text holds the hash, so nothing of it is quoted here.
    if ($Text.IndexOf([char]0) -ge 0) { return & $whole 'Unrecognised' "$leaf holds NUL characters, so it may be UTF-16 without a byte order mark; it is not read." }
    # A field quoted in a detail or problem: a long one is never shown, as it may be the hash (a file without a header
    # has its row where the header should be).
    $safe = {
        param([string] $Field)
        $field = $Field.Trim() -replace '[\x00-\x1f]', ''
        if ($field.Length -gt 40) { "($($field.Length) characters, not shown)" } else { $field }
    }
    $lines = @($Text -split '\r?\n' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    $expected = [string[]]@($Catalog.hashHeader)
    $header = Split-ITCsvLine -Line $lines[0]
    if ($null -eq $header) { return & $whole 'Unrecognised' "The header of $leaf ($($lines[0].Length) characters, not shown) has a quote that does not close." }
    $shownHeader = (@(foreach ($field in $header) { & $safe $field })) -join ','
    $positions = New-Object 'System.Collections.Generic.Dictionary[string,int]' ([System.StringComparer]::Ordinal)
    for ($i = 0; $i -lt $header.Count; $i++) {
        $name = $header[$i].Trim()
        if ($expected -ccontains $name -and -not $positions.ContainsKey($name)) { $positions[$name] = $i }
    }
    $missing = @($expected | Where-Object { -not $positions.ContainsKey($_) })
    if ($missing.Count) { return & $whole 'Unrecognised' "The header of $leaf is not Autopilot's ($($expected -join ',')): it lacks $($missing -join ', '). It is: '$(Format-ITFoundValue $shownHeader 300)'." }
    $extra = [string[]]@(for ($i = 0; $i -lt $header.Count; $i++) { if (-not ($positions.Values -contains $i)) { & $safe $header[$i] } })
    $rows = @($lines | Select-Object -Skip 1)
    if ($rows.Count -eq 0) { return & $whole 'Unrecognised' "$leaf has a header and no row." }
    $parsed = New-Object 'System.Collections.Generic.List[object]'
    for ($r = 0; $r -lt $rows.Count; $r++) {
        $fields = Split-ITCsvLine -Line $rows[$r]
        # A row's text holds the hash, so it is never quoted: only its place and its number of fields.
        if ($null -eq $fields) { return & $whole 'Unrecognised' "Row $($r + 1) of $leaf has a quote that does not close." }
        if ($fields.Count -ne $header.Count) { return & $whole 'Unrecognised' "Row $($r + 1) of $leaf has $($fields.Count) field(s), and its header $($header.Count)." }
        $parsed.Add($fields)
    }
    if ($extra.Count) { Add-ITFactProblem -List $Problems -Area 'Autopilot' -Source $SourceFile -Message "$leaf has columns this module does not read: $($extra -join ', '). The serial number, product ID and hash are still read." -Kind Unrecognised }
    if ($parsed.Count -gt 1) {
        $serials = (@(foreach ($fields in ($parsed | Select-Object -First 5)) { "'$(& $safe $fields[$positions['Device Serial Number']])'" })) -join ', '
        $part = & $whole 'NotDetermined' "$leaf has $($parsed.Count) rows (serial numbers $serials$(if ($parsed.Count -gt 5) { ', ...' })). MdmDiagnosticsTool writes one row for the device, so which one is this device's cannot be told; none is shown."
        $part.ExtraColumns = $extra
        return $part
    }
    $fields = $parsed[0]
    $where = "$SourceFile, row 1"
    $serialText = $fields[$positions['Device Serial Number']].Trim()
    $productText = $fields[$positions['Windows Product ID']].Trim()
    $hashText = $fields[$positions['Hardware Hash']].Trim()
    $serial = $(if ($serialText) { New-ITFact -Name 'SerialNumber' -Value $serialText -Source "$where (Device Serial Number)" } else { New-ITFact -Name 'SerialNumber' -Status NotFound -Source $where -Detail 'The Device Serial Number column is empty.' })
    $product = $(if ($productText) { New-ITFact -Name 'ProductId' -Value $productText -Source "$where (Windows Product ID)" } else { New-ITFact -Name 'ProductId' -Status NotFound -Source $where -Detail 'The Windows Product ID column is empty.' })
    $hash = $null
    if (-not $hashText) { $hash = New-ITFact -Name 'Hash' -Status NotFound -Source $where -Detail 'The Hardware Hash column is empty.' }
    else {
        $bad = [regex]::Match($hashText, '[^A-Za-z0-9+/=]')
        $padding = [regex]::Match($hashText, '=+$')
        $misplaced = $hashText.IndexOf('=') -ge 0 -and ($hashText.IndexOf('=') -ne $hashText.Length - $padding.Length -or $padding.Length -gt 2)
        $text = $null
        if ($bad.Success) { $text = "The Hardware Hash ($($hashText.Length) characters) is not base64: the character at position $($bad.Index + 1) is not a base64 character." }
        elseif ($misplaced -or $hashText.Length % 4 -ne 0) { $text = "The Hardware Hash ($($hashText.Length) characters) is not base64: its length or padding is not that of base64." }
        if ($text) {
            Add-ITFactProblem -List $Problems -Area 'Autopilot' -Source $SourceFile -Message $text -Kind Unrecognised
            $hash = New-ITFact -Name 'Hash' -Status Unrecognised -Source "$where (Hardware Hash)" -Detail $text
        }
        else { $hash = New-ITFact -Name 'Hash' -Value $hashText -Source "$where (Hardware Hash)" -Detail "$($hashText.Length) characters of base64. Sensitive: anyone holding it can import the device into a Windows Autopilot tenant." }
    }
    [pscustomobject]@{
        Status       = 'Found'
        Source       = $SourceFile
        Detail       = $null
        OtherFiles   = [string[]]@()
        SerialNumber = $serial
        ProductId    = $product
        Hash         = $hash
        ExtraColumns = $extra
    }
}
