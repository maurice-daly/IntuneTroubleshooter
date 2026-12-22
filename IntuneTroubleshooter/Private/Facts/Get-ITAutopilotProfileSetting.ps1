function ConvertFrom-ITOobeConfig {
    <#
    .SYNOPSIS
        Decodes CloudAssignedOobeConfig, the bit field of OOBE settings in the Autopilot profile, bit by bit, each bit
        with the source of its meaning.
    .DESCRIPTION
        Only bit meanings that can be cited are decoded (Data/Facts/Autopilot.json):
        - oobeConfigBits, Basis Documented: Microsoft's Windows Autopilot troubleshooting FAQ documents bits 1
          SkipCortanaOptIn, 2 OobeUserNotLocalAdmin, 4 SkipExpressSettings, 8 SkipOemRegistration and 16 SkipEula
          (https://learn.microsoft.com/autopilot/troubleshooting-faq#where-are-the-windows-autopilot-profile-settings-received-from-the-windows-autopilot-deployment-service-stored).
        - oobeDecoderBits, Basis Decoder: the bits Microsoft does not document, as the published decoder
          Get-AutopilotDiagnostics 5.6 by Michael Niehaus labels them (PowerShell Gallery,
          https://www.powershellgallery.com/packages/Get-AutopilotDiagnostics/5.6): 32 TPM attestation, 64 AAD device
          auth, 128 AAD TPM Required, 256 Skip Windows upgrade UX, 512 Enable patch download, 1024 Skip keyboard.
        Any other bit set is not interpreted: it is listed in UnrecognisedBits as 'unrecognised bit 0x..' text.
    .OUTPUTS
        Value (the number), Settings (Microsoft's names of the documented bits set), DecoderSettings (the decoder's
        labels of the other bits set), UnrecognisedBits (hex, such as 0x800) and Bits (each bit set: Bit, Hex, Name,
        Basis Documented, Decoder or Unrecognised).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][long] $Value, [Parameter(Mandatory)] $Catalog)
    $bits = New-Object 'System.Collections.Generic.List[object]'
    $settings = New-Object 'System.Collections.Generic.List[string]'
    $decoder = New-Object 'System.Collections.Generic.List[string]'
    $unrecognised = New-Object 'System.Collections.Generic.List[string]'
    for ($bit = [long]1; $bit -le $Value -and $bit -le [long][int]::MaxValue; $bit = $bit * 2) {
        if (-not ($Value -band $bit)) { continue }
        $hex = '0x{0:X}' -f $bit
        $documented = Get-ITPropertyValue $Catalog.oobeConfigBits ([string]$bit)
        $decoded = Get-ITPropertyValue $Catalog.oobeDecoderBits ([string]$bit)
        if ($null -ne $documented) {
            $settings.Add([string]$documented)
            $bits.Add([pscustomobject]@{ Bit = [int]$bit; Hex = $hex; Name = [string]$documented; Basis = 'Documented' })
        }
        elseif ($null -ne $decoded) {
            $decoder.Add([string]$decoded)
            $bits.Add([pscustomobject]@{ Bit = [int]$bit; Hex = $hex; Name = [string]$decoded; Basis = 'Decoder' })
        }
        else {
            $unrecognised.Add($hex)
            $bits.Add([pscustomobject]@{ Bit = [int]$bit; Hex = $hex; Name = "unrecognised bit $hex"; Basis = 'Unrecognised' })
        }
    }
    [pscustomobject]@{
        Value            = [int]$Value
        Settings         = [string[]]$settings.ToArray()
        DecoderSettings  = [string[]]$decoder.ToArray()
        UnrecognisedBits = [string[]]$unrecognised.ToArray()
        Bits             = $bits.ToArray()
    }
}

function Get-ITOobeConfigText {
    <#
    .SYNOPSIS
        One line that names the decoded bits of CloudAssignedOobeConfig and where each meaning comes from.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] $Decoded)
    $parts = New-Object 'System.Collections.Generic.List[string]'
    if (@($Decoded.Settings).Count) { $parts.Add("$(@($Decoded.Settings) -join ', ') (Microsoft)") }
    if (@($Decoded.DecoderSettings).Count) { $parts.Add("$(@($Decoded.DecoderSettings) -join ', ') (Get-AutopilotDiagnostics 5.6)") }
    foreach ($hex in @($Decoded.UnrecognisedBits)) { $parts.Add("unrecognised bit $hex") }
    if ($parts.Count -eq 0) { return 'no bit set' }
    $parts -join '; '
}

function Get-ITAutopilotProfileCopy {
    <#
    .SYNOPSIS
        Reads the copies of the Autopilot profile that the package holds, each on its own, and the device preparation
        page state.
    .DESCRIPTION
        - ztd: AutopilotDDSZTDFile.json in the MDM diagnostics cab (already read by the caller: ZtdRead).
        - registry: HKLM\SOFTWARE\Microsoft\Provisioning\Diagnostics\Autopilot in the MDM registry dump (Microsoft's
          troubleshooting FAQ documents this key as where the downloaded profile's settings are stored).
        - cacheKey and cache: HKLM\SOFTWARE\Microsoft\Provisioning\AutopilotPolicyCache in the dump, its values
          (ProfileAvailable) and the JSON of its PolicyJsonCache value (observed, not documented: in the packages it
          holds the fields of AutopilotDDSZTDFile.json and a few more).
        - devicePreparation: HKLM\SOFTWARE\Microsoft\Provisioning\AutopilotSettings\DevicePreparation in the dump, the
          DevicePreparation CSP's page state.
        Each copy is Found (Data holds the JSON object, or the key's values by name), NotFound (no evidence, with why),
        Unreadable (with the source's error as a problem) or Unrecognised (PolicyJsonCache that is not JSON text of an
        object, with what was found as a problem).
    #>
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param(
        [Parameter(Mandatory)] $Session,
        [Parameter(Mandatory)] $Catalog,
        [AllowNull()] $ZtdRead,
        [Parameter(Mandatory)][AllowEmptyCollection()] $Problems
    )
    $names = $Catalog.sourceNames
    $new = {
        param([string] $Name, [string] $Label, [string] $Status, [string] $Source, [string] $Detail, $Data)
        [pscustomobject]@{ Name = $Name; Label = $Label; Status = $Status; Source = $Source; Detail = $Detail; Data = $(if ($Status -eq 'Found') { $Data }) }
    }
    $copies = [ordered]@{}
    $ztdStatus = [string](Get-ITPropertyValue $ZtdRead 'Status')
    if (-not $ztdStatus) { $ztdStatus = 'NotFound' }
    $ztdData = Get-ITPropertyValue $ZtdRead 'Data'
    $ztdDetail = [string](Get-ITPropertyValue $ZtdRead 'Detail')
    if ($ztdStatus -eq 'Found' -and $ztdData -isnot [System.Management.Automation.PSCustomObject]) {
        # ConvertFrom-ITAutopilotProfile has recorded the problem.
        $ztdStatus = 'Unrecognised'
        $ztdDetail = "$($names.ztd) does not hold a JSON object."
    }
    $copies['ztd'] = & $new 'ztd' $names.ztd $ztdStatus ([string](Get-ITPropertyValue $ZtdRead 'Source')) $ztdDetail $ztdData

    $registryName = [string]$Catalog.sources.registry
    $read = $null
    try { $read = Read-ITAutopilotSource -Session $Session -Name $registryName -File $Catalog.files.registry -Problems $Problems }
    catch {
        Add-ITFactProblem -List $Problems -Area 'Autopilot' -Source $registryName -Message (Get-ITErrorText $_)
        $read = [pscustomobject]@{ Status = 'Unreadable'; Data = $null; Source = $null; Detail = "The MDM registry dump could not be read: $(Get-ITErrorText $_)" }
    }
    $keyOf = {
        param([string] $Name, [string] $Label, [string] $Path)
        if ($read.Status -ne 'Found') { return & $new $Name $Label $read.Status $read.Source $read.Detail $null }
        $key = Get-ITRegistryKey -Registry $read.Data -Path $Path
        if ($null -eq $key) { return & $new $Name $Label 'NotFound' $read.Source "The MDM registry dump ($($read.Source)) has no $Path key." $null }
        & $new $Name $Label 'Found' "$($read.Source) ($Path)" $null $key.Values
    }
    $copies['registry'] = & $keyOf 'registry' $names.registry $Catalog.registry.diagnostics
    $copies['cacheKey'] = & $keyOf 'cacheKey' $names.cacheKey $Catalog.registry.policyCache
    $copies['devicePreparation'] = & $keyOf 'devicePreparation' 'registry DevicePreparation' $Catalog.registry.devicePreparation

    # PolicyJsonCache: a JSON object in a string value.
    $cacheKey = $copies['cacheKey']
    $valueName = [string]$Catalog.registry.policyCacheValue
    $cacheSource = "$($cacheKey.Source)\$valueName"
    if ($cacheKey.Status -ne 'Found') { $copies['cache'] = & $new 'cache' $names.cache $cacheKey.Status $cacheKey.Source $cacheKey.Detail $null }
    else {
        $value = $null
        if (-not $cacheKey.Data.TryGetValue($valueName, [ref] $value)) { $copies['cache'] = & $new 'cache' $names.cache 'NotFound' $cacheKey.Source "$($Catalog.registry.policyCache) has no $valueName value." $null }
        elseif ($value.Data -isnot [string]) {
            $text = "$valueName is not text ($($value.Type)): '$(Format-ITFoundValue $value.Data)'."
            Add-ITFactProblem -List $Problems -Area 'Autopilot' -Source $cacheSource -Message $text -Kind Unrecognised
            $copies['cache'] = & $new 'cache' $names.cache 'Unrecognised' $cacheSource $text $null
        }
        else {
            $json = $null
            $text = $null
            try { $json = ConvertFrom-ITJson -Text $value.Data }
            catch { $text = "$valueName is not JSON: $(Get-ITErrorText $_)" }
            if ($null -eq $text -and $json -isnot [System.Management.Automation.PSCustomObject]) { $text = "$valueName does not hold a JSON object: '$(Format-ITFoundValue $value.Data)'." }
            if ($null -ne $text) {
                Add-ITFactProblem -List $Problems -Area 'Autopilot' -Source $cacheSource -Message $text -Kind Unrecognised
                $copies['cache'] = & $new 'cache' $names.cache 'Unrecognised' $cacheSource $text $null
            }
            else { $copies['cache'] = & $new 'cache' $names.cache 'Found' $cacheSource $null $json }
        }
    }
    $copies
}

function Get-ITAutopilotCopyValue {
    <#
    .SYNOPSIS
        The raw value of one field in one copy of the profile: Found $false when the copy does not have it.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Copy, [Parameter(Mandatory)][string] $Field)
    if ($Copy.Status -ne 'Found' -or $null -eq $Copy.Data) { return [pscustomobject]@{ Found = $false; Value = $null; Type = $null } }
    if ($Copy.Data -is [System.Management.Automation.PSCustomObject]) {
        $property = $Copy.Data.PSObject.Properties[$Field]
        if ($null -eq $property) { return [pscustomobject]@{ Found = $false; Value = $null; Type = $null } }
        return [pscustomobject]@{ Found = $true; Value = $property.Value; Type = 'Json' }
    }
    $value = $null
    if ($Copy.Data.TryGetValue($Field, [ref] $value)) { return [pscustomobject]@{ Found = $true; Value = $value.Data; Type = [string]$value.Type } }
    [pscustomobject]@{ Found = $false; Value = $null; Type = $null }
}

function ConvertTo-ITAutopilotSettingValue {
    <#
    .SYNOPSIS
        Reads one raw value of a profile setting as the setting's type, or says why it is not recognised.
    .DESCRIPTION
        Status is Found (Value, Text and Key, the form copies are compared in), Empty (an empty or blank text) or
        Unrecognised (Detail says what was found, cut to 100 characters). Types: text (trimmed), guid (without braces;
        compared as lowercase), code (a whole number from the setting's table; another number is Unrecognised), bits
        (CloudAssignedOobeConfig, ConvertFrom-ITOobeConfig), number (a whole number, shown and not interpreted unless
        settingMeanings names its value), bool (true or false) and time (yyyy-MM-ddTHH:mm:ssZ, with or without
        fractions of a second, as UTC).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Setting, [AllowNull()] $Raw, [Parameter(Mandatory)] $Catalog, [Parameter(Mandatory)][string] $Field)
    $result = [pscustomobject]@{ Status = 'Found'; Value = $null; Text = $null; Key = $null; Detail = $null; Decoded = $null }
    $bad = { param([string] $Text) $result.Status = 'Unrecognised'; $result.Detail = $Text; $result }
    $whole = $Raw -is [int] -or $Raw -is [long] -or $Raw -is [int16] -or $Raw -is [byte]
    $meanings = Get-ITPropertyValue $Catalog.settingMeanings ([string]$Setting.name)
    switch ([string]$Setting.type) {
        { $_ -in 'text', 'guid', 'time' } {
            if ($null -eq $Raw) { $result.Status = 'Empty'; $result.Key = ''; $result.Detail = "$Field is null."; return $result }
            if ($Raw -isnot [string]) { return & $bad "$Field is not text: '$(Format-ITFoundValue $Raw)'." }
            $text = $Raw.Trim()
            if (-not $text) { $result.Status = 'Empty'; $result.Key = ''; $result.Detail = "$Field is empty."; return $result }
            if ($_ -eq 'guid') {
                if ($text -notmatch '^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$') { return & $bad "$Field '$(Format-ITFoundValue $text)' is not a GUID without braces." }
                $result.Value = $text
                $result.Key = $text.ToLowerInvariant()
                return $result
            }
            if ($_ -eq 'time') {
                $parsed = [datetime]::MinValue
                $formats = [string[]]@("yyyy-MM-dd'T'HH:mm:ss'Z'", "yyyy-MM-dd'T'HH:mm:ss.FFFFFFF'Z'")
                $styles = [System.Globalization.DateTimeStyles]'AssumeUniversal, AdjustToUniversal'
                if (-not [datetime]::TryParseExact($text, $formats, [cultureinfo]::InvariantCulture, $styles, [ref] $parsed)) { return & $bad "$Field '$(Format-ITFoundValue $text)' is not a UTC time (yyyy-MM-ddTHH:mm:ssZ)." }
                $time = [datetime]::SpecifyKind($parsed, [DateTimeKind]::Utc)
                $result.Value = $time
                $result.Text = $time.ToString('yyyy-MM-dd HH:mm:ss', [cultureinfo]::InvariantCulture) + ' UTC'
                $result.Key = [string]$time.Ticks
                return $result
            }
            $result.Value = $text
            $result.Key = $text
            $meaning = Get-ITPropertyValue $meanings $text
            if ($null -ne $meaning) { $result.Text = [string]$meaning }
            return $result
        }
        'code' {
            $table = Get-ITPropertyValue $Catalog ([string]$Setting.codes)
            $known = (@(foreach ($entry in $table.PSObject.Properties) { "$($entry.Name) $($entry.Value)" })) -join ', '
            if (-not $whole) { return & $bad "$Field is not a whole number: '$(Format-ITFoundValue $Raw)' (Microsoft documents $known)." }
            $meaning = Get-ITPropertyValue $table ([string]$Raw)
            if ($null -eq $meaning) { return & $bad "$Field is $Raw, which Microsoft does not document (it documents $known)." }
            $result.Value = [int]$Raw
            $result.Text = [string]$meaning
            $result.Key = [string]$Raw
            return $result
        }
        'bits' {
            if (-not $whole -or $Raw -lt 0 -or $Raw -gt [int]::MaxValue) { return & $bad "$Field is not a bit field (a whole number from 0): '$(Format-ITFoundValue $Raw)'." }
            $decoded = ConvertFrom-ITOobeConfig -Value ([long]$Raw) -Catalog $Catalog
            $result.Value = [int]$Raw
            $result.Decoded = $decoded
            $result.Text = Get-ITOobeConfigText -Decoded $decoded
            $result.Key = [string]$Raw
            return $result
        }
        'number' {
            if (-not $whole) { return & $bad "$Field is not a whole number: '$(Format-ITFoundValue $Raw)'." }
            $result.Value = [long]$Raw
            $result.Key = [string]$Raw
            $meaning = Get-ITPropertyValue $meanings ([string]$Raw)
            if ($null -ne $meaning) { $result.Text = [string]$meaning }
            return $result
        }
        'bool' {
            if ($Raw -isnot [bool]) { return & $bad "$Field is not true or false: '$(Format-ITFoundValue $Raw)'." }
            $result.Value = $Raw
            $result.Text = $(if ($Raw) { 'true' } else { 'false' })
            $result.Key = [string]$Raw
            return $result
        }
        default { return & $bad "The setting type '$(Format-ITFoundValue $Setting.type)' in Data/Facts/Autopilot.json is not one this module version knows." }
    }
}

function Get-ITAutopilotProfileSetting {
    <#
    .SYNOPSIS
        The settings of the Autopilot profile the device received, each from every copy that holds it, with whether
        the copies agree.
    .DESCRIPTION
        For each setting of 'settings' in Data/Facts/Autopilot.json, reads its field in each copy that has one
        (Get-ITAutopilotProfileCopy) and gives:
        - Sources: each copy's value (Copy, Source, File, Field, Status Found, Empty or Unrecognised, Value, Text,
          Detail);
        - Agreement: None (no copy has the field), Single (one copy), Agree (every copy that has it gives the same
          value) or Disagree;
        - Status: Found (Value and Text, the decoded meaning when one is known), NotFound (no copy has it, or every
          copy that has it is empty), NotDetermined (the copies disagree: Detail names each value; a note says so) or
          Unrecognised (no copy holds a value this module recognises).
        Basis says where the field's meaning comes from (Documented, Observed); for CloudAssignedOobeConfig each bit
        says its own (Bits). An Unrecognised value is a problem of kind Unrecognised naming the copy and the field; so is
        each unrecognised bit of CloudAssignedOobeConfig, once per setting.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] $Copies,
        [Parameter(Mandatory)] $Catalog,
        [Parameter(Mandatory)][AllowEmptyCollection()] $Problems,
        [Parameter(Mandatory)][AllowEmptyCollection()] $Notes
    )
    $list = New-Object 'System.Collections.Generic.List[object]'
    $order = 'ztd', 'registry', 'cache', 'cacheKey'
    $ztdChecked = @($Catalog.profileFields.PSObject.Properties | ForEach-Object { [string]$_.Value })
    foreach ($setting in @($Catalog.settings)) {
        try {
            $fields = $setting.fields
            $sources = New-Object 'System.Collections.Generic.List[object]'
            $notRead = New-Object 'System.Collections.Generic.List[string]'
            $without = New-Object 'System.Collections.Generic.List[string]'
            $primary = $null
            foreach ($copyName in $order) {
                $field = [string](Get-ITPropertyValue $fields $copyName)
                if (-not $field) { continue }
                if (-not $primary) { $primary = $field }
                $copy = $Copies[$copyName]
                if ($copy.Status -ne 'Found') { $notRead.Add($copy.Label); continue }
                $raw = Get-ITAutopilotCopyValue -Copy $copy -Field $field
                if (-not $raw.Found) { $without.Add($copy.Label); continue }
                $read = ConvertTo-ITAutopilotSettingValue -Setting $setting -Raw $raw.Value -Catalog $Catalog -Field $field
                # The ZTD file's fields that ConvertFrom-ITAutopilotProfile checks have their problem there already.
                $checked = $copyName -eq 'ztd' -and $ztdChecked -contains $field
                if ($read.Status -eq 'Unrecognised' -and -not $checked) { Add-ITFactProblem -List $Problems -Area 'Autopilot' -Source "$($copy.Source) ($field)" -Message $read.Detail -Kind Unrecognised }
                $sources.Add([pscustomobject]@{ Copy = $copyName; Source = $copy.Label; File = $copy.Source; Field = $field; Status = $read.Status; Value = $read.Value; Text = $read.Text; Detail = $read.Detail; Key = $read.Key; Decoded = $read.Decoded })
            }
            $reference = $null
            $referenceName = [string](Get-ITPropertyValue $setting 'reference')
            if ($referenceName) { $reference = Get-ITPropertyValue $Catalog.references $referenceName }
            $item = [ordered]@{
                Name      = [string]$setting.name
                Label     = [string]$setting.label
                Field     = $primary
                Type      = [string]$setting.type
                Basis     = [string]$setting.basis
                Reference = $reference
                Status    = 'NotFound'
                Value     = $null
                Text      = $null
                Bits      = $null
                Agreement = 'None'
                Sources   = $null
                Detail    = $null
            }
            $considered = @($sources | Where-Object { $_.Status -ne 'Unrecognised' })
            $where = { param($Entry) "$($Entry.Source) ($($Entry.Field))" }
            $shown = { param($Entry) if ($Entry.Status -eq 'Empty') { 'empty' } elseif ($null -ne $Entry.Text -and [string]$setting.type -ne 'bits') { "$(Format-ITFoundValue $Entry.Value) ($($Entry.Text))" } else { "'$(Format-ITFoundValue $Entry.Value)'" } }
            if ($sources.Count -eq 0) {
                $parts = New-Object 'System.Collections.Generic.List[string]'
                if ($without.Count) { $parts.Add("$(@($without) -join ', ') $(if ($without.Count -eq 1) { 'has' } else { 'have' }) no $primary") }
                if ($notRead.Count) { $parts.Add("not read: $(@($notRead) -join ', ')") }
                $item.Detail = $(if ($parts.Count) { ($parts -join '; ') + '.' } else { "No copy of the profile was read." })
            }
            elseif ($considered.Count -eq 0) {
                $item.Status = 'Unrecognised'
                $item.Agreement = $(if ($sources.Count -eq 1) { 'Single' } else { 'Agree' })
                $item.Detail = (@($sources | ForEach-Object { $_.Detail }) -join ' ')
            }
            else {
                $keys = @($considered | ForEach-Object { [string]$_.Key } | Select-Object -Unique)
                $item.Agreement = $(if ($considered.Count -eq 1) { 'Single' } elseif ($keys.Count -eq 1) { 'Agree' } else { 'Disagree' })
                if ($keys.Count -gt 1) {
                    $item.Status = 'NotDetermined'
                    $item.Detail = "The copies disagree: $((@($considered | ForEach-Object { "$(& $where $_) $(& $shown $_)" })) -join '; ')."
                    $Notes.Add("The copies of the Autopilot profile disagree on $($setting.label): $((@($considered | ForEach-Object { "$(& $where $_) $(& $shown $_)" })) -join '; ').")
                }
                elseif ($considered[0].Status -eq 'Empty') {
                    $emptyMeaning = Get-ITPropertyValue $Catalog.emptyMeanings ([string]$setting.name)
                    $item.Detail = "$primary is empty in $((@($considered | ForEach-Object { $_.Source })) -join ', ').$(if ($null -ne $emptyMeaning) { " $emptyMeaning" })"
                }
                else {
                    $first = $considered[0]
                    $item.Status = 'Found'
                    $item.Value = $first.Value
                    $item.Text = $first.Text
                    if ($null -ne $first.Decoded) {
                        $item.Bits = $first.Decoded.Bits
                        if (@($first.Decoded.UnrecognisedBits).Count) {
                            $message = "$primary is $($first.Value): $((@($first.Decoded.UnrecognisedBits | ForEach-Object { "unrecognised bit $_" })) -join ', '), which neither Microsoft nor Get-AutopilotDiagnostics 5.6 names; not interpreted."
                            Add-ITFactProblem -List $Problems -Area 'Autopilot' -Source "$($first.File) ($($first.Field))" -Message $message -Kind Unrecognised
                        }
                    }
                    $item.Detail = $(if ($considered.Count -gt 1) { "The same in $((@($considered | ForEach-Object { $_.Source })) -join ', ')." } else { $null })
                }
                $odd = @($sources | Where-Object { $_.Status -eq 'Unrecognised' })
                if ($odd.Count) { $item.Detail = (@($item.Detail) + @($odd | ForEach-Object { "$(& $where $_): $($_.Detail)" }) | Where-Object { $_ }) -join ' ' }
            }
            foreach ($entry in $sources) { $entry.PSObject.Properties.Remove('Key'); $entry.PSObject.Properties.Remove('Decoded') }
            $item.Sources = $sources.ToArray()
            $list.Add([pscustomobject]$item)
        }
        catch {
            Add-ITFactProblem -List $Problems -Area 'Autopilot' -Source "Autopilot profile setting $(Format-ITFoundValue (Get-ITPropertyValue $setting 'name'))" -Message (Get-ITErrorText $_)
            $list.Add([pscustomobject]@{ Name = [string](Get-ITPropertyValue $setting 'name'); Label = [string](Get-ITPropertyValue $setting 'label'); Field = $null; Type = [string](Get-ITPropertyValue $setting 'type'); Basis = [string](Get-ITPropertyValue $setting 'basis'); Reference = $null; Status = 'Unreadable'; Value = $null; Text = $null; Bits = $null; Agreement = 'None'; Sources = @(); Detail = "The setting could not be read: $(Get-ITErrorText $_)" })
        }
    }
    $list.ToArray()
}

function Get-ITAutopilotSettingItem {
    <#
    .SYNOPSIS
        One setting of the profile settings list by name, or nothing.
    #>
    [CmdletBinding()]
    param([AllowNull()][object[]] $Settings, [Parameter(Mandatory)][string] $Name)
    foreach ($item in @($Settings)) { if ($null -ne $item -and [string]$item.Name -eq $Name) { return $item } }
}

function New-ITAutopilotBasisItem {
    <#
    .SYNOPSIS
        One item of evidence for the deployment type: where it was read, what it says, how its meaning is known.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Creates an in-memory object only.')]
    [CmdletBinding()]
    param([AllowNull()][string] $Source, [AllowNull()][string] $Field, [AllowNull()] $Value, [Parameter(Mandatory)][string] $Basis, [Parameter(Mandatory)][string] $Meaning, [AllowNull()][string] $Reference)
    [pscustomobject]@{ Source = $Source; Field = $Field; Value = $Value; Basis = $Basis; Meaning = $Meaning; Reference = $Reference }
}

function Get-ITSettingSourceText {
    <#
    .SYNOPSIS
        Where a setting's value was read: the copies, joined.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] $Setting)
    $names = @(@(Get-ITPropertyList $Setting 'Sources') | Where-Object { $_.Status -ne 'Unrecognised' } | ForEach-Object { $_.Source })
    if ($names.Count) { return $names -join ', ' }
    $null
}

function Get-ITLoggedOobeSetting {
    <#
    .SYNOPSIS
        The OOBE settings Autopilot logged applying during the deployment: event 109 of the ModernDeployment-Diagnostics-
        Provider Autopilot log (observed, not documented).
    .DESCRIPTION
        In the packages, event 109 gives Message1 AUTOPILOT_OOBE_SETTINGS_<name> and Message2 enabled or disabled, at the
        time of the deployment (the profile's download time), and in device preparation packages other text with an
        empty Message2. The names are shown as logged and not interpreted. An event 109 whose Message1 starts with
        AUTOPILOT_OOBE_SETTINGS_ but whose name or value is not of that form is Unrecognised (a problem). Event 109
        records of another kind are counted in Detail, with an example, and not read. Items are grouped by name and
        value, with the count and the first and last time (UTC).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Session, [Parameter(Mandatory)] $Catalog, [Parameter(Mandatory)][AllowEmptyCollection()] $Problems)
    $settings = $Catalog.oobeEvent
    $name = [string]$Catalog.sources.events
    $basis = "Event $($settings.eventId) of the ModernDeployment-Diagnostics-Provider Autopilot log names an OOBE setting Autopilot applied and whether it is enabled or disabled: observed in the packages, not documented, so the names are shown as logged and not interpreted."
    $part = [pscustomobject]@{ Status = 'NotFound'; Source = $null; Detail = $null; Basis = $basis; Items = @() }
    $events = Get-ITSourceData -Session $Session -Name $name
    $status = @(Get-ITSourceStatus -Session $Session -Name $name)[0]
    $part.Source = $(if (@($status.Files).Count) { [string]$status.Files[0] } else { $null })
    foreach ($warning in @($status.Warnings)) { Add-ITFactProblem -List $Problems -Area 'Autopilot' -Source $name -Message $warning -Kind Unrecognised }
    $errors = @($status.Errors)
    foreach ($text in $errors) { Add-ITFactProblem -List $Problems -Area 'Autopilot' -Source $name -Message $text }
    if ($errors.Count) {
        $part.Status = 'Unreadable'
        $part.Detail = "The Autopilot event log could not be read: $(Format-ITFoundValue ($errors -join '; ') 300)"
        return $part
    }
    if (-not $status.Present) {
        $part.Detail = "The package has no $($Catalog.files.events)."
        return $part
    }
    $groups = [ordered]@{}
    $other = 0
    $example = $null
    $prefix = [string]$settings.prefix
    $values = @($settings.values | ForEach-Object { [string]$_ })
    foreach ($record in @($events)) {
        $data = Get-ITPropertyValue $record 'Data'
        if ([string](Get-ITPropertyValue $data 'EventID') -ne [string]$settings.eventId) { continue }
        $fields = Get-ITPropertyValue $data 'Fields'
        $settingName = [string](Get-ITPropertyValue $fields ([string]$settings.nameField))
        $settingValue = [string](Get-ITPropertyValue $fields ([string]$settings.valueField))
        $recordNumber = Get-ITPropertyValue $record 'Record'
        if (-not $settingName.StartsWith($prefix, [System.StringComparison]::Ordinal)) {
            $other++
            if ($null -eq $example) { $example = "$settingName=$settingValue" }
            continue
        }
        if ($settingName -notmatch '^[A-Z0-9_]+$' -or $values -notcontains $settingValue) {
            Add-ITFactProblem -List $Problems -Area 'Autopilot' -Source "$($part.Source) (event $($settings.eventId)$(if ($null -ne $recordNumber) { ", record $recordNumber" }))" -Message "Event $($settings.eventId) names '$(Format-ITFoundValue $settingName)' with '$(Format-ITFoundValue $settingValue)', which is not an OOBE setting name and enabled or disabled." -Kind Unrecognised
            continue
        }
        $time = Get-ITPropertyValue $record 'TimestampUtc'
        $key = "$settingName=$settingValue"
        if (-not $groups.Contains($key)) { $groups[$key] = [pscustomobject]@{ Name = $settingName.Substring($prefix.Length); Event = $settingName; Value = $settingValue; Count = 0; FirstUtc = $null; LastUtc = $null; Record = $null } }
        $group = $groups[$key]
        $group.Count++
        if ($time -is [datetime]) {
            if ($null -eq $group.FirstUtc -or $time -lt $group.FirstUtc) { $group.FirstUtc = $time }
            if ($null -eq $group.LastUtc -or $time -ge $group.LastUtc) { $group.LastUtc = $time; $group.Record = $recordNumber }
        }
    }
    $part.Items = @($groups.Values)
    $part.Status = $(if ($groups.Count) { 'Found' } else { 'NotFound' })
    $details = New-Object 'System.Collections.Generic.List[string]'
    if (-not $groups.Count) { $details.Add("The Autopilot event log ($($part.Source)) has no event $($settings.eventId) that names an OOBE setting; the log keeps a limited number of records, so older ones may be gone.") }
    if ($other) { $details.Add("$other event $($settings.eventId) record$(if ($other -ne 1) { 's' }) of another kind (such as '$(Format-ITFoundValue $example)') $(if ($other -ne 1) { 'are' } else { 'is' }) not read.") }
    $part.Detail = $(if ($details.Count) { $details -join ' ' } else { $null })
    $part
}

function Get-ITAutopilotProfileDownload {
    <#
    .SYNOPSIS
        Whether the device holds an Autopilot profile, and when it does not, what the package says about why.
    .DESCRIPTION
        State, from the profile settings (all copies):
        - Downloaded: a copy names the profile's tenant (CloudAssignedTenantId).
        - Failed: no copy names a tenant, and ErrorCode is a number other than 0 with an ErrorReason other than
          ZtdDeviceIsNotRegistered (observed fields of AutopilotDDSZTDFile.json and PolicyJsonCache: the profile request
          failed). The finding Autopilot.ProfileNotDownloaded.
        - NotRegistered: ErrorReason ZtdDeviceIsNotRegistered (observed, with ErrorCode 807, on devices that are not
          registered), or CloudAssignedTenantId empty in every copy without an error (Microsoft: blank means the device
          is not registered with Windows Autopilot).
        - CannotTell otherwise (no copy read, the copies disagree, a value not recognised), with the reason.
    #>
    [CmdletBinding()]
    param([AllowNull()][object[]] $Settings, [Parameter(Mandatory)] $Catalog)
    $tenant = Get-ITAutopilotSettingItem -Settings $Settings -Name 'TenantId'
    $code = Get-ITAutopilotSettingItem -Settings $Settings -Name 'DownloadErrorCode'
    $reason = Get-ITAutopilotSettingItem -Settings $Settings -Name 'DownloadErrorReason'
    $found = { param($Item) [string](Get-ITPropertyValue $Item 'Status') -eq 'Found' }
    $notRegistered = [string]$Catalog.notRegisteredReason
    $faq = [string]$Catalog.references.faq.url
    $result = [pscustomobject]@{ State = 'CannotTell'; Reason = $null; ErrorCode = $null; ErrorReason = $null; Evidence = @() }
    if (& $found $code) { $result.ErrorCode = $code.Value }
    if (& $found $reason) { $result.ErrorReason = $reason.Value }
    $evidence = New-Object 'System.Collections.Generic.List[object]'
    if (& $found $tenant) {
        $result.State = 'Downloaded'
        $result.Reason = "The device holds an Autopilot profile from the tenant $($tenant.Value) ($(Get-ITSettingSourceText $tenant))."
        $evidence.Add((New-ITAutopilotBasisItem -Source (Get-ITSettingSourceText $tenant) -Field $tenant.Field -Value $tenant.Value -Basis 'Documented' -Meaning 'The tenant the device is registered with in Windows Autopilot (Microsoft).' -Reference $faq))
    }
    elseif ((& $found $code) -and $code.Value -ne 0 -and (& $found $reason) -and [string]$reason.Value -cne $notRegistered) {
        $result.State = 'Failed'
        $result.Reason = "No copy of the profile names a tenant, and $(Get-ITSettingSourceText $code) records ErrorCode $($code.Value) with ErrorReason '$(Format-ITFoundValue $reason.Value)'."
        $evidence.Add((New-ITAutopilotBasisItem -Source (Get-ITSettingSourceText $code) -Field $code.Field -Value $code.Value -Basis 'Observed' -Meaning 'The error of the profile request (observed, not documented).' -Reference $null))
        $evidence.Add((New-ITAutopilotBasisItem -Source (Get-ITSettingSourceText $reason) -Field $reason.Field -Value $reason.Value -Basis 'Observed' -Meaning 'Why the profile request failed (observed, not documented).' -Reference $null))
    }
    elseif ((& $found $reason) -and [string]$reason.Value -ceq $notRegistered) {
        $result.State = 'NotRegistered'
        $result.Reason = "$(Get-ITSettingSourceText $reason) records ErrorReason $notRegistered$(if (& $found $code) { " (ErrorCode $($code.Value))" }): the Windows Autopilot service answered that the device is not registered (observed on devices that are not registered)."
        $evidence.Add((New-ITAutopilotBasisItem -Source (Get-ITSettingSourceText $reason) -Field $reason.Field -Value $reason.Value -Basis 'Observed' -Meaning 'Seen on devices that are not registered with Windows Autopilot (observed, not documented).' -Reference $null))
    }
    elseif ([string](Get-ITPropertyValue $tenant 'Status') -eq 'NotFound' -and [string](Get-ITPropertyValue $tenant 'Agreement') -ne 'None' -and -not (& $found $code)) {
        $result.State = 'NotRegistered'
        $result.Reason = "CloudAssignedTenantId is empty ($(Get-ITPropertyValue $tenant 'Detail')): Microsoft says blank means the device is not registered with Windows Autopilot."
        $evidence.Add((New-ITAutopilotBasisItem -Source ((@(Get-ITPropertyList $tenant 'Sources') | ForEach-Object { $_.Source }) -join ', ') -Field 'CloudAssignedTenantId' -Value '' -Basis 'Documented' -Meaning 'Blank: the device is not registered with Windows Autopilot (Microsoft).' -Reference $faq))
    }
    else {
        $why = [string](Get-ITPropertyValue $tenant 'Detail')
        $result.Reason = "Whether the device holds an Autopilot profile cannot be told: CloudAssignedTenantId is $(switch ([string](Get-ITPropertyValue $tenant 'Status')) { 'NotDetermined' { 'given differently by the copies' } 'Unrecognised' { 'not recognised' } default { 'in no copy read' } })$(if ($why) { " ($why)" })."
    }
    $result.Evidence = $evidence.ToArray()
    $result
}

function Compare-ITAutopilotJoinType {
    <#
    .SYNOPSIS
        Compares the join type the Autopilot profile sets with how dsregcmd /status shows the device joined.
    .DESCRIPTION
        CloudAssignedDomainJoinMethod (Microsoft: 0 Microsoft Entra joined, 1 Microsoft Entra hybrid joined) against
        dsregcmd's AzureAdJoined and DomainJoined (Microsoft documents both: hybrid joined is both YES):
        - 0 with DomainJoined NO and AzureAdJoined YES, or 1 with both YES: Match.
        - 0 with DomainJoined YES, or 1 with DomainJoined NO and AzureAdJoined YES: Differ (Autopilot.JoinTypeMismatch).
        - CannotTell otherwise, with the reason: a value missing or not recognised, the copies disagreeing, the device
          not joined at all, or 1 with DomainJoined YES and AzureAdJoined NO (the hybrid registration may not have
          completed yet: the device registers in Microsoft Entra ID after the domain join).
    #>
    [CmdletBinding()]
    param([AllowNull()][object[]] $Settings, [AllowNull()] $Joined)
    $join = Get-ITAutopilotSettingItem -Settings $Settings -Name 'JoinMethod'
    $aad = Get-ITPropertyValue $Joined 'AzureAdJoined'
    $domain = Get-ITPropertyValue $Joined 'DomainJoined'
    $found = { param($Item) [string](Get-ITPropertyValue $Item 'Status') -eq 'Found' }
    $result = [pscustomobject]@{ State = 'CannotTell'; Reason = $null; ProfileJoinMethod = $null; ProfileJoinText = $null; ProfileSource = (Get-ITSettingSourceText $join); AzureAdJoined = $null; DomainJoined = $null; JoinedSource = [string](Get-ITPropertyValue $Joined 'Source') }
    if (-not (& $found $join)) {
        $why = [string](Get-ITPropertyValue $join 'Detail')
        $result.Reason = "The join type of the Autopilot profile is not known$(if ($why) { ": $why" } else { '.' })"
        return $result
    }
    $result.ProfileJoinMethod = [int]$join.Value
    $result.ProfileJoinText = [string]$join.Text
    if (-not (& $found $aad) -or -not (& $found $domain)) {
        $result.Reason = 'How the device is joined is not known: dsregcmd /status does not give both AzureAdJoined and DomainJoined.'
        return $result
    }
    $result.AzureAdJoined = [bool]$aad.Value
    $result.DomainJoined = [bool]$domain.Value
    $device = "dsregcmd /status shows AzureAdJoined $(if ($result.AzureAdJoined) { 'YES' } else { 'NO' }) and DomainJoined $(if ($result.DomainJoined) { 'YES' } else { 'NO' })"
    if (-not $result.AzureAdJoined -and -not $result.DomainJoined) {
        $result.Reason = "$device`: the device is not joined, so there is no join to compare with the profile's."
        return $result
    }
    switch ($result.ProfileJoinMethod) {
        0 {
            if ($result.DomainJoined) { $result.State = 'Differ'; $result.Reason = "The profile sets $($join.Text) (CloudAssignedDomainJoinMethod 0), but $device`: the device is joined to an on-premises domain." }
            else { $result.State = 'Match'; $result.Reason = "The profile sets $($join.Text), and $device." }
        }
        1 {
            if ($result.DomainJoined -and $result.AzureAdJoined) { $result.State = 'Match'; $result.Reason = "The profile sets $($join.Text), and $device." }
            elseif ($result.AzureAdJoined) { $result.State = 'Differ'; $result.Reason = "The profile sets $($join.Text) (CloudAssignedDomainJoinMethod 1), but $device`: the device is Microsoft Entra joined, not joined to an on-premises domain." }
            else { $result.Reason = "The profile sets $($join.Text), and $device`: the device is domain joined, and its Microsoft Entra hybrid registration may not have completed yet, so the join cannot be compared." }
        }
    }
    $result
}

function Get-ITAutopilotDeploymentType {
    <#
    .SYNOPSIS
        The Autopilot deployment type: what the profile sets (Profile) and, apart from it, what the package shows ran
        (Run), each with the evidence it rests on and, when it is not known, what is missing.
    .DESCRIPTION
        Profile.Value:
        - UserDrivenHybridJoin: CloudAssignedDomainJoinMethod 1. Microsoft documents that self-deploying mode supports
          only Microsoft Entra join, so a hybrid join profile is user-driven (pre-provisioning is a user-driven profile
          that allows it).
        - UserDrivenEntraJoin: CloudAssignedDomainJoinMethod 0, and CloudAssignedOobeConfig shows a setting a
          self-deploying profile cannot have: OobeUserNotLocalAdmin or SkipEula clear (Microsoft: a self-deploying
          profile always hides the license terms and makes the user a standard user), or none of bits 0x20 (TPM
          attestation), 0x40 (AAD device auth) and 0x80 (AAD TPM Required) set (as Get-AutopilotDiagnostics 5.6 decodes
          them; Microsoft: self-deploying mode uses TPM attestation).
        - NoProfile: the device holds no profile (ProfileDownload NotRegistered or Failed).
        - Unknown otherwise, with what is missing: in particular when the profile is Microsoft Entra join with one of
          the attestation bits set and nothing excluding self-deploying, which fits self-deploying mode and also a
          user-driven profile that allows pre-provisioning: no documented field tells them apart.
        Profile.UsesTpmAttestation: Found true when bit 0x20 or 0x80 is set, false when both are clear (Basis Decoder).
        Profile.AllowsPreProvisioning: always NotDetermined: no documented field, and no bit the decoder names, says so.
        Run.Value:
        - AutopilotProfile: the device holds an Autopilot profile (ProfileDownload Downloaded).
        - DevicePreparation: no Autopilot profile, and the DevicePreparation CSP's PageStatus is 1 to 4 (Microsoft: 1
          Enabled, 2 InProgress, 3 ExitOnSuccess, 4 ExitOnFailure).
        - NotAutopilot: no profile (ProfileDownload NotRegistered) and no device preparation page state.
        - Unknown otherwise (a failed profile request, nothing read), with what is missing.
        Run.PreProvisioned and Run.ExistingDevices: always NotDetermined, with why (no signal this module can verify).
        Value (the whole): DevicePreparation, NotAutopilot, the profile's value when the run used an Autopilot profile,
        or Unknown.
    #>
    [CmdletBinding()]
    param([AllowNull()][object[]] $Settings, [Parameter(Mandatory)] $Copies, [AllowNull()] $Download, [Parameter(Mandatory)] $Catalog, [Parameter(Mandatory)][AllowEmptyCollection()] $Problems)
    $texts = $Catalog.deploymentTypes
    $refs = $Catalog.references
    $found = { param($Item) [string](Get-ITPropertyValue $Item 'Status') -eq 'Found' }
    $join = Get-ITAutopilotSettingItem -Settings $Settings -Name 'JoinMethod'
    $oobe = Get-ITAutopilotSettingItem -Settings $Settings -Name 'OobeConfig'
    $downloadState = [string](Get-ITPropertyValue $Download 'State')

    # What the profile sets.
    $profileEvidence = New-Object 'System.Collections.Generic.List[object]'
    $profileMissing = New-Object 'System.Collections.Generic.List[string]'
    $profileValue = 'Unknown'
    $oobeSource = Get-ITSettingSourceText $oobe
    $bitSet = { param([int] $Bit) (& $found $oobe) -and (([long]$oobe.Value) -band $Bit) }
    if ($downloadState -in 'NotRegistered', 'Failed') {
        $profileValue = 'NoProfile'
        $profileEvidence.AddRange([object[]]@(Get-ITPropertyList $Download 'Evidence'))
    }
    elseif ($downloadState -ne 'Downloaded') { $profileMissing.Add("Whether the device holds an Autopilot profile: $(Get-ITPropertyValue $Download 'Reason')") }
    else {
        if (& $found $join) {
            $profileEvidence.Add((New-ITAutopilotBasisItem -Source (Get-ITSettingSourceText $join) -Field $join.Field -Value $join.Value -Basis 'Documented' -Meaning "$($join.Text) (Microsoft documents CloudAssignedDomainJoinMethod 0 Microsoft Entra joined, 1 Microsoft Entra hybrid joined)." -Reference $refs.existingDevices.url))
        }
        if ((& $found $join) -and [int]$join.Value -eq 1) {
            $profileValue = 'UserDrivenHybridJoin'
            $profileEvidence.Add((New-ITAutopilotBasisItem -Source $null -Field $null -Value $null -Basis 'Documented' -Meaning 'Self-deploying mode supports only Microsoft Entra join, not Microsoft Entra hybrid join (Microsoft), so a hybrid join profile is user-driven.' -Reference $refs.selfDeploying.url))
        }
        elseif (& $found $join) {
            $notSelfDeploying = New-Object 'System.Collections.Generic.List[object]'
            if (& $found $oobe) {
                if (-not (& $bitSet 2)) { $notSelfDeploying.Add((New-ITAutopilotBasisItem -Source $oobeSource -Field $oobe.Field -Value $oobe.Value -Basis 'Documented' -Meaning 'Bit 0x2 OobeUserNotLocalAdmin (Microsoft) is clear: the user is not made a standard user. A self-deploying profile always sets the user account type to Standard (Microsoft).' -Reference $refs.selfDeployingProfile.url)) }
                if (-not (& $bitSet 16)) { $notSelfDeploying.Add((New-ITAutopilotBasisItem -Source $oobeSource -Field $oobe.Field -Value $oobe.Value -Basis 'Documented' -Meaning 'Bit 0x10 SkipEula (Microsoft) is clear: the license terms are shown. A self-deploying profile always hides them (Microsoft).' -Reference $refs.selfDeployingProfile.url)) }
                if (-not (& $bitSet 32) -and -not (& $bitSet 64) -and -not (& $bitSet 128)) { $notSelfDeploying.Add((New-ITAutopilotBasisItem -Source $oobeSource -Field $oobe.Field -Value $oobe.Value -Basis 'Decoder' -Meaning 'Bits 0x20 (TPM attestation), 0x40 (AAD device auth) and 0x80 (AAD TPM Required), as Get-AutopilotDiagnostics 5.6 decodes them, are clear. Self-deploying mode uses TPM attestation (Microsoft).' -Reference $refs.decoder.url)) }
                if ($notSelfDeploying.Count) {
                    $profileValue = 'UserDrivenEntraJoin'
                    $profileEvidence.AddRange($notSelfDeploying.ToArray())
                }
                else {
                    $set = @(foreach ($bit in 32, 64, 128) { if (& $bitSet $bit) { '0x{0:X} ({1})' -f $bit, (Get-ITPropertyValue $Catalog.oobeDecoderBits ([string]$bit)) } })
                    $profileEvidence.Add((New-ITAutopilotBasisItem -Source $oobeSource -Field $oobe.Field -Value $oobe.Value -Basis 'Decoder' -Meaning "Bits $($set -join ', ') are set, as Get-AutopilotDiagnostics 5.6 decodes them: this fits self-deploying mode, and also a user-driven profile that allows pre-provisioning." -Reference $refs.decoder.url))
                    $profileMissing.Add('Whether the profile is self-deploying or user-driven with pre-provisioning: no documented field of the profile names its deployment mode.')
                }
            }
            else { $profileMissing.Add("CloudAssignedOobeConfig, which can exclude self-deploying mode: $(if ($oobe) { $oobe.Detail } else { 'not read' })") }
        }
        else { $profileMissing.Add("CloudAssignedDomainJoinMethod, the join type: $(if ($join) { $join.Detail } else { 'not read' })") }
    }
    $attestation = $null
    if (& $found $oobe) {
        $uses = (& $bitSet 32) -or (& $bitSet 128)
        $attestation = New-ITFact -Name 'UsesTpmAttestation' -Value $uses -Source $oobeSource -Detail $(if ($uses) { "CloudAssignedOobeConfig $($oobe.Value) sets $((@(foreach ($bit in 32, 128) { if (& $bitSet $bit) { '0x{0:X} ({1})' -f $bit, (Get-ITPropertyValue $Catalog.oobeDecoderBits ([string]$bit)) } })) -join ' and '), as Get-AutopilotDiagnostics 5.6 decodes it (not documented by Microsoft)." } else { "CloudAssignedOobeConfig $($oobe.Value) sets neither 0x20 (TPM attestation) nor 0x80 (AAD TPM Required), as Get-AutopilotDiagnostics 5.6 decodes them (not documented by Microsoft)." })
    }
    else { $attestation = New-ITFact -Name 'UsesTpmAttestation' -Status $(if ($oobe -and $oobe.Status -in 'NotDetermined', 'Unrecognised') { 'NotDetermined' } else { 'NotFound' }) -Source $oobeSource -Detail "CloudAssignedOobeConfig: $(if ($oobe) { $oobe.Detail } else { 'not read' })" }
    $preProvisioning = New-ITFact -Name 'AllowsPreProvisioning' -Status NotDetermined -Detail "Whether the profile allows pre-provisioning (Intune's 'Allow pre-provisioned deployment') cannot be told: no documented field of the profile, and no bit Get-AutopilotDiagnostics 5.6 names, says so."
    $profilePart = [pscustomobject]@{
        Value                 = $profileValue
        Text                  = [string](Get-ITPropertyValue $texts $profileValue)
        Evidence              = $profileEvidence.ToArray()
        Missing               = [string[]]$profileMissing.ToArray()
        UsesTpmAttestation    = $attestation
        AllowsPreProvisioning = $preProvisioning
    }

    # What the package shows ran.
    $runEvidence = New-Object 'System.Collections.Generic.List[object]'
    $runMissing = New-Object 'System.Collections.Generic.List[string]'
    $runValue = 'Unknown'
    $pageEvidence = $null
    $page = $Copies['devicePreparation']
    if ($page.Status -eq 'Found') {
        $raw = Get-ITAutopilotCopyValue -Copy $page -Field ([string]$Catalog.registry.pageStatus)
        if ($raw.Found) {
            $known = (@(foreach ($entry in $Catalog.devicePreparationPageStatus.PSObject.Properties) { "$($entry.Name) $($entry.Value)" })) -join ', '
            $meaning = $(if ($raw.Value -is [long] -or $raw.Value -is [int]) { Get-ITPropertyValue $Catalog.devicePreparationPageStatus ([string]$raw.Value) })
            if ($null -eq $meaning) { Add-ITFactProblem -List $Problems -Area 'Autopilot' -Source "$($page.Source) ($($Catalog.registry.pageStatus))" -Message "PageStatus '$(Format-ITFoundValue $raw.Value)' is not a value the DevicePreparation CSP documents ($known)." -Kind Unrecognised }
            elseif ([long]$raw.Value -ge 1) { $pageEvidence = New-ITAutopilotBasisItem -Source $page.Source -Field ([string]$Catalog.registry.pageStatus) -Value ([long]$raw.Value) -Basis 'Documented' -Meaning "$meaning (DevicePreparation CSP): the device received the Windows Autopilot device preparation page." -Reference $refs.devicePreparationCsp.url }
        }
    }
    switch ($downloadState) {
        'Downloaded' {
            $runValue = 'AutopilotProfile'
            $runEvidence.AddRange([object[]]@(Get-ITPropertyList $Download 'Evidence'))
            $downloaded = Get-ITAutopilotSettingItem -Settings $Settings -Name 'PolicyDownloadDate'
            if (& $found $downloaded) { $runEvidence.Add((New-ITAutopilotBasisItem -Source (Get-ITSettingSourceText $downloaded) -Field $downloaded.Field -Value $downloaded.Text -Basis 'Observed' -Meaning 'When the device downloaded the profile (observed, not documented).' -Reference $null)) }
            if ($null -ne $pageEvidence) { $runEvidence.Add($pageEvidence) }
        }
        default {
            if ($null -ne $pageEvidence) {
                $runValue = 'DevicePreparation'
                $runEvidence.Add($pageEvidence)
                $runEvidence.AddRange([object[]]@(Get-ITPropertyList $Download 'Evidence'))
            }
            elseif ($downloadState -eq 'NotRegistered') {
                $runValue = 'NotAutopilot'
                $runEvidence.AddRange([object[]]@(Get-ITPropertyList $Download 'Evidence'))
                $runEvidence.Add((New-ITAutopilotBasisItem -Source $(if ($page.Status -eq 'Found') { $page.Source } else { $null }) -Field ([string]$Catalog.registry.pageStatus) -Value $null -Basis 'Documented' -Meaning $(if ($page.Status -eq 'Found') { 'The device preparation page state is not 1 to 4 (DevicePreparation CSP).' } else { "No device preparation page state: $($page.Detail)" }) -Reference $refs.devicePreparationCsp.url))
            }
            else {
                $runEvidence.AddRange([object[]]@(Get-ITPropertyList $Download 'Evidence'))
                $runMissing.Add("Whether the device holds an Autopilot profile: $(Get-ITPropertyValue $Download 'Reason')")
                if ($page.Status -ne 'Found') { $runMissing.Add("The device preparation page state: $($page.Detail)") }
            }
        }
    }
    $runPart = [pscustomobject]@{
        Value           = $runValue
        Text            = [string](Get-ITPropertyValue $texts $runValue)
        Evidence        = $runEvidence.ToArray()
        Missing         = [string[]]$runMissing.ToArray()
        PreProvisioned  = (New-ITFact -Name 'PreProvisioned' -Status NotDetermined -Detail 'Whether the technician flow of pre-provisioning ran cannot be told: the package has no signal of it that this module can verify.')
        ExistingDevices = (New-ITFact -Name 'ExistingDevices' -Status NotDetermined -Detail 'Whether the device was deployed with Autopilot for existing devices cannot be told: AutopilotConfigurationFile.json, which that deployment places on the device, is not among the files the package holds.')
    }

    $value = switch ($runValue) { 'DevicePreparation' { 'DevicePreparation' } 'NotAutopilot' { 'NotAutopilot' } 'AutopilotProfile' { $profileValue } default { 'Unknown' } }
    $missing = New-Object 'System.Collections.Generic.List[string]'
    if ($runValue -eq 'AutopilotProfile') { $missing.AddRange([string[]]$profileMissing.ToArray()) }
    $missing.AddRange([string[]]$runMissing.ToArray())
    $evidence = New-Object 'System.Collections.Generic.List[object]'
    $evidence.AddRange([object[]]$runEvidence.ToArray())
    if ($runValue -eq 'AutopilotProfile') { foreach ($item in $profileEvidence) { $evidence.Add($item) } }
    [pscustomobject]@{
        Value    = $value
        Text     = [string](Get-ITPropertyValue $texts $value)
        Evidence = $evidence.ToArray()
        Missing  = [string[]]$missing.ToArray()
        Profile  = $profilePart
        Run      = $runPart
    }
}

function New-ITProfileNotDownloadedFinding {
    <#
    .SYNOPSIS
        The fact finding for a device whose profile request failed (ProfileDownload Failed), or nothing.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Creates an in-memory object only.')]
    [CmdletBinding()]
    param([AllowNull()] $Download, [AllowNull()][object[]] $Settings, [Parameter(Mandatory)] $Catalog)
    if ([string](Get-ITPropertyValue $Download 'State') -ne 'Failed') { return }
    $rule = $Catalog.findings.profileNotDownloaded
    $code = Get-ITAutopilotSettingItem -Settings $Settings -Name 'DownloadErrorCode'
    $evidence = New-Object 'System.Collections.Generic.List[object]'
    foreach ($entry in @(Get-ITPropertyList $code 'Sources')) {
        $reasonEntry = @(@(Get-ITPropertyList (Get-ITAutopilotSettingItem -Settings $Settings -Name 'DownloadErrorReason') 'Sources') | Where-Object { $_.Copy -eq $entry.Copy })
        $excerpt = "$($entry.Field): $($entry.Value)$(if ($reasonEntry.Count) { "; $($reasonEntry[0].Field): $($reasonEntry[0].Value)" })"
        $evidence.Add((New-ITAutopilotEvidence -SourceFile $entry.File -Record $null -Excerpt $excerpt))
    }
    $downloadDate = Get-ITAutopilotSettingItem -Settings $Settings -Name 'PolicyDownloadDate'
    $when = $(if ([string](Get-ITPropertyValue $downloadDate 'Status') -eq 'Found') { " on $($downloadDate.Text)" } else { '' })
    [pscustomobject]@{
        PSTypeName  = 'IntuneTroubleshooter.FactFinding'
        Id          = [string]$rule.id
        Category    = 'Autopilot'
        Title       = [string]$rule.title
        Severity    = [string]$rule.severity
        Confidence  = [string]$rule.confidence
        Summary     = "Windows asked the Windows Autopilot service for the device's profile$when and the request failed: ErrorCode $($Download.ErrorCode), ErrorReason '$(Format-ITFoundValue $Download.ErrorReason)'. No copy of the profile names a tenant, so whether the device is registered with Windows Autopilot is not known from the package."
        Cause       = [string]$rule.cause
        Mark        = [string]$rule.mark
        Evidence    = $evidence.ToArray()
        References  = @($rule.references)
        Subject     = [string]$rule.subject
        InstanceKey = 'Autopilot/ProfileNotDownloaded'
        Problem     = New-ITFindingProblem ([string]$rule.title)
        ErrorCode   = New-ITFindingCode -Code ([string]$Download.ErrorCode)
    }
}

function New-ITJoinTypeMismatchFinding {
    <#
    .SYNOPSIS
        The fact finding for a device joined another way than its Autopilot profile sets (JoinComparison Differ), or
        nothing.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Creates an in-memory object only.')]
    [CmdletBinding()]
    param([AllowNull()] $Comparison, [AllowNull()][object[]] $Settings, [Parameter(Mandatory)] $Catalog)
    if ([string](Get-ITPropertyValue $Comparison 'State') -ne 'Differ') { return }
    $rule = $Catalog.findings.joinTypeMismatch
    $join = Get-ITAutopilotSettingItem -Settings $Settings -Name 'JoinMethod'
    $evidence = New-Object 'System.Collections.Generic.List[object]'
    foreach ($entry in @(@(Get-ITPropertyList $join 'Sources') | Where-Object { $_.Status -eq 'Found' })) {
        $evidence.Add((New-ITAutopilotEvidence -SourceFile $entry.File -Record $null -Excerpt "$($entry.Field): $($entry.Value) ($($entry.Text))"))
    }
    $evidence.Add((New-ITAutopilotEvidence -SourceFile $Comparison.JoinedSource -Record $null -Excerpt "AzureAdJoined : $(if ($Comparison.AzureAdJoined) { 'YES' } else { 'NO' }); DomainJoined : $(if ($Comparison.DomainJoined) { 'YES' } else { 'NO' })"))
    [pscustomobject]@{
        PSTypeName  = 'IntuneTroubleshooter.FactFinding'
        Id          = [string]$rule.id
        Category    = 'Autopilot'
        Title       = [string]$rule.title
        Severity    = [string]$rule.severity
        Confidence  = [string]$rule.confidence
        Summary     = [string]$Comparison.Reason
        Cause       = [string]$rule.cause
        Mark        = [string]$rule.mark
        Evidence    = $evidence.ToArray()
        References  = @($rule.references)
        Subject     = [string]$rule.subject
        InstanceKey = 'Autopilot/JoinTypeMismatch'
        Problem     = New-ITFindingProblem ([string]$rule.title)
        ErrorCode   = $null
    }
}
