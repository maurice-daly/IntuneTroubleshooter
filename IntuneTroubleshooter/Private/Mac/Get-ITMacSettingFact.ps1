function ConvertTo-ITMacSettingText {
    <#
    .SYNOPSIS
        One value of a profile as short text on one line, for a list of entries: 'name: value; name: value', with
        lists in square brackets and nested entries in braces. The collector's own words for a value it did not keep
        ('(not collected: text)') are left as they are.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] $Node, [int] $Depth = 0)
    if ($null -eq $Node) { return '(empty)' }
    if ($Node -is [bool]) { return $(if ($Node) { 'true' } else { 'false' }) }
    if ($Node -is [string]) { return $Node }
    if ($Node -is [System.Management.Automation.PSCustomObject]) {
        if ($Depth -ge 8) { return '{...}' }
        $parts = @(foreach ($property in $Node.PSObject.Properties) { "$($property.Name): $(ConvertTo-ITMacSettingText -Node $property.Value -Depth ($Depth + 1))" })
        $text = $parts -join '; '
        return $(if ($Depth -gt 0) { "{$text}" } else { $text })
    }
    if ($Node -is [System.Collections.IEnumerable]) {
        if ($Depth -ge 8) { return '[...]' }
        return '[' + ((@(foreach ($item in $Node) { ConvertTo-ITMacSettingText -Node $item -Depth ($Depth + 1) })) -join ', ') + ']'
    }
    [System.Convert]::ToString($Node, [cultureinfo]::InvariantCulture)
}

function ConvertTo-ITMacSettingValue {
    <#
    .SYNOPSIS
        The settings in one node of a payload, as flat entries: Name, Kind (Boolean, Number, Text, List, Entries, Empty),
        Value (for a true/false or a number), Display, Collected, Items and Compare.
    .DESCRIPTION
        A dictionary gives one entry for each setting in it, named 'parent.child', down to -MaxDepth; below that it is
        one entry that lists what it holds. A list is one entry: its values when they are plain, or one line for each
        entry when they are dictionaries. The collector keeps a value only when its name is on its list of safe names
        and writes '(not collected: text)' otherwise: such a value is Collected false and shown as 'value not
        collected', never as a value. Compare is text two entries can be compared by, and nothing when a part of the
        value was not collected.
    #>
    [CmdletBinding()]
    param([AllowNull()] $Node, [Parameter(Mandatory)][AllowEmptyString()][string] $Name, [int] $Depth = 0, [int] $MaxDepth = 6, [int] $MaxItems = 200)
    $culture = [cultureinfo]::InvariantCulture
    $entry = {
        param([string] $Kind, $Value, [string] $Display, [bool] $Collected, [string[]] $Items, $Compare, [int] $Omitted = 0)
        [pscustomobject]@{ Name = $Name; Kind = $Kind; Value = $Value; Display = $Display; Collected = $Collected; Items = [string[]]@($Items); ItemsOmitted = $Omitted; Compare = $Compare }
    }
    $notCollected = '^\(not collected: (?<kind>[a-z]+)\)$'
    if ($null -eq $Node) { return & $entry 'Empty' $null '(empty)' $true @() 'Empty|' }
    if ($Node -is [bool]) { $text = $(if ($Node) { 'true' } else { 'false' }); return & $entry 'Boolean' $Node $text $true @() "Boolean|$text" }
    if ($Node -is [string]) {
        if ($Node -cmatch $notCollected) {
            $kind = $Matches['kind']
            return & $entry ($kind.Substring(0, 1).ToUpperInvariant() + $kind.Substring(1)) $null 'value not collected' $false @() $null
        }
        return & $entry 'Text' $Node $Node $true @() "Text|$Node"
    }
    if ($Node -is [System.Management.Automation.PSCustomObject]) {
        $properties = @($Node.PSObject.Properties)
        if ($properties.Count -eq 0) { return & $entry 'Empty' $null '(empty)' $true @() 'Empty|' }
        if ($Depth -ge $MaxDepth) {
            $lines = @(foreach ($property in $properties) { "$($property.Name): $(ConvertTo-ITMacSettingText -Node $property.Value -Depth 1)" })
            $kept = @($lines | Select-Object -First $MaxItems)
            return & $entry 'Entries' $null "$($properties.Count) setting$(if ($properties.Count -ne 1) { 's' }), not expanded" $true $kept $null ($lines.Count - $kept.Count)
        }
        foreach ($property in $properties) {
            $child = $(if ($Name) { "$Name.$($property.Name)" } else { [string]$property.Name })
            ConvertTo-ITMacSettingValue -Node $property.Value -Name $child -Depth ($Depth + 1) -MaxDepth $MaxDepth -MaxItems $MaxItems
        }
        return
    }
    if ($Node -is [System.Collections.IEnumerable]) {
        $list = @($Node)
        if ($list.Count -eq 0) { return & $entry 'List' $null '(empty list)' $true @() 'List|' }
        $plain = $true
        foreach ($item in $list) { if ($null -eq $item -or $item -is [System.Management.Automation.PSCustomObject] -or ($item -isnot [string] -and $item -is [System.Collections.IEnumerable])) { $plain = $false; break } }
        $lines = @(foreach ($item in $list) { ConvertTo-ITMacSettingText -Node $item })
        $kept = @($lines | Select-Object -First $MaxItems)
        $missing = @($lines | Where-Object { $_ -match '\(not collected: [a-z]+\)' }).Count
        if ($plain) {
            if ($missing -eq $list.Count) { return & $entry 'List' $null "$($list.Count) value$(if ($list.Count -ne 1) { 's' }), not collected" $false @() $null }
            $compare = $(if ($missing -eq 0) { 'List|' + ($lines -join [string][char]0x1f) })
            return & $entry 'List' $null ($kept -join ', ') $true $kept $compare ($lines.Count - $kept.Count)
        }
        $compare = $(if ($missing -eq 0) { 'Entries|' + ($lines -join [string][char]0x1f) })
        return & $entry 'Entries' $null "$($list.Count) entr$(if ($list.Count -ne 1) { 'ies' } else { 'y' })" $true $kept $compare ($lines.Count - $kept.Count)
    }
    $text = [System.Convert]::ToString($Node, $culture)
    & $entry 'Number' $Node $text $true @() "Number|$text"
}

function Get-ITMacSettingFact {
    <#
    .SYNOPSIS
        The settings in the profiles installed on a Mac, one row for each setting, in the shape the Windows settings
        facts have (Get-ITAppliedSetting), with the installed profiles and the settings two profiles set differently.
    .DESCRIPTION
        Read from commands/profiles.json, the collector's filtered copy of "profiles show -all": an object with a list
        of profiles for the computer ("_computerlevel", Scope Device) and one for each user (Scope User). Each payload
        of a profile gives its settings (ConvertTo-ITMacSettingValue). The payload com.apple.ManagedClient.preferences
        holds managed preferences by app: each app's preference domain is the Area of its rows, as it is for a payload
        whose type is the domain itself.

        Result (docs/MACOS-REPORT-PARITY.md, Settings; ADR 0023):
        - Installed: the profile is there. That the setting took effect is not checked, and the row says so.
        - Conflict: two profiles set the same managed preference, for the same level, to different values that were
          both collected. Microsoft documents that Apple then applies one at random (SettingsMac.json,
          references.conflicts), so the winner is not known. Only preference domains get this result. For a payload
          type that Apple defines, macOS combines payloads by rules of its own, so a difference there is told in the
          row's text and is not called a conflict.
        - A value that was not collected is never compared: the row says that another profile sets it too.
        Failed is not made here: it would need Apple's log.

        What is installed is all this shows. A policy that was assigned and never arrived leaves nothing here.
    .OUTPUTS
        IntuneTroubleshooter.AppliedSettings, with Profiles, ProfileSummary, Findings and Problems.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Session)
    $problems = New-Object 'System.Collections.Generic.List[object]'
    $unrecognised = New-Object 'System.Collections.Generic.List[string]'
    $request = 'profiles show -all'
    $read = Read-ITMacJson -Session $Session -Path 'commands/profiles.json' -Request $request
    $result = [pscustomobject]@{
        PSTypeName     = 'IntuneTroubleshooter.AppliedSettings'
        Evidence       = 'Read'
        Reason         = $null
        Source         = "$($read.Path) (profiles show -all, filtered by the collector)"
        AsOf           = $null
        CollectedUtc   = $(if ($Session.CollectedAtUtc -is [datetime]) { $Session.CollectedAtUtc })
        Settings       = @()
        Profiles       = @()
        ProfileSummary = $null
        Summary        = $null
        OtherFailures  = @()
        Unrecognised   = [string[]]@()
        Findings       = @()
        Problems       = @()
    }
    $stop = {
        param([string] $Evidence, [string] $Reason, [switch] $Problem)
        if ($Problem) { Add-ITFactProblem -List $problems -Area 'Settings' -Source $read.Path -Message $Reason }
        $result.Evidence = $Evidence
        $result.Reason = $Reason
        $result.Problems = $problems.ToArray()
        $result
    }
    if ($read.Error) { return & $stop 'Unreadable' "The installed profiles could not be read: $($read.Error)" -Problem }
    if (-not $read.Found) { return & $stop 'NoEvidence' ([string]$read.Reason) }
    if ($read.Data -isnot [System.Management.Automation.PSCustomObject]) { return & $stop 'Unrecognised' 'The file does not hold an object with a list of profiles for the computer and for each user.' -Problem }

    $catalog = Get-ITFactCatalog -Name SettingsMac
    $payloadNames = Get-ITPropertyValue $catalog 'payloads'
    $preferenceNames = Get-ITPropertyValue $catalog 'preferences'
    $texts = Get-ITPropertyValue $catalog 'results'
    $schemaBase = [string](Get-ITPropertyValue $catalog 'schemaBase')
    $managed = Get-ITPropertyValue $catalog 'managedPreferences'
    $managedType = [string](Get-ITPropertyValue $managed 'type')
    $maxDepth = 6
    $maxItems = 200
    $limitValues = Get-ITPropertyValue $catalog 'limits'
    if ([int](Get-ITPropertyValue $limitValues 'depth') -gt 0) { $maxDepth = [int](Get-ITPropertyValue $limitValues 'depth') }
    if ([int](Get-ITPropertyValue $limitValues 'listItems') -gt 0) { $maxItems = [int](Get-ITPropertyValue $limitValues 'listItems') }
    $culture = [cultureinfo]::InvariantCulture
    $text = { param($Value) if ($Value -is [string] -and $Value -and $Value -notmatch '^\(not collected: [a-z]+\)$') { $Value } }
    $reference = {
        param([string] $Type)
        if (-not $Type) { return }
        $known = Get-ITPropertyValue $payloadNames $Type
        if ($Type -ceq $managedType) { $known = $managed }
        $file = [string](Get-ITPropertyValue $known 'schema')
        if ($file -and $schemaBase) { [pscustomobject]@{ title = "Apple's schema for $Type"; url = $schemaBase + [uri]::EscapeDataString($file) } }
    }

    $rows = New-Object 'System.Collections.Generic.List[object]'
    $profiles = New-Object 'System.Collections.Generic.List[object]'
    $payloadCount = 0
    $unknownTypes = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::Ordinal)
    foreach ($owner in $read.Data.PSObject.Properties) {
        $scope = $(if ($owner.Name -ceq '_computerlevel') { 'Device' } else { 'User' })
        $userName = $(if ($scope -eq 'User') { [string]$owner.Name })
        if ($null -ne $owner.Value -and $owner.Value -isnot [System.Collections.IEnumerable]) {
            $unrecognised.Add("The profiles of '$(Format-ITFoundValue $owner.Name 60)' are not a list.")
            continue
        }
        $number = 0
        foreach ($installed in (Get-ITJsonArray $owner.Value)) {
            $number++
            if ($installed -isnot [System.Management.Automation.PSCustomObject]) { $unrecognised.Add("Profile $number of '$(Format-ITFoundValue $owner.Name 60)' is not an object."); continue }
            $identifier = & $text (Get-ITPropertyValue $installed 'ProfileIdentifier')
            $uuid = & $text (Get-ITPropertyValue $installed 'ProfileUUID')
            $displayName = & $text (Get-ITPropertyValue $installed 'ProfileDisplayName')
            $profileName = $(if ($displayName) { $displayName } elseif ($identifier) { $identifier } else { "Profile $number (no name collected)" })
            $installedUtc = $null
            $installedText = $null
            $rawDate = Get-ITPropertyValue $installed 'ProfileInstallDate'
            $parsed = [datetimeoffset]::MinValue
            if ($rawDate -is [string] -and [datetimeoffset]::TryParseExact($rawDate.Trim(), 'yyyy-MM-dd HH:mm:ss zzz', $culture, [System.Globalization.DateTimeStyles]::None, [ref] $parsed)) { $installedUtc = $parsed.UtcDateTime }
            elseif ($null -ne $rawDate -and "$rawDate" -ne '') {
                $installedText = "Not a time this module reads: $(Format-ITFoundValue $rawDate 60)"
                $unrecognised.Add("ProfileInstallDate '$(Format-ITFoundValue $rawDate 60)' of the profile '$(Format-ITFoundValue $profileName 80)' is not in the form '2026-05-07 18:08:45 +0000'.")
            }
            $removal = Get-ITPropertyValue $installed 'ProfileRemovalDisallowed'
            $removalDisallowed = $(if ($removal -is [bool]) { $removal } elseif ("$removal" -eq 'true') { $true } elseif ("$removal" -eq 'false') { $false })
            $profileKey = "$scope|$userName|$(if ($identifier) { $identifier } else { "#$number" })|$uuid"
            $types = New-Object 'System.Collections.Generic.List[string]'
            $profileRows = 0
            $payloadNumber = 0
            foreach ($payload in (Get-ITJsonArray (Get-ITPropertyValue $installed 'ProfileItems'))) {
                $payloadNumber++
                if ($payload -isnot [System.Management.Automation.PSCustomObject]) { $unrecognised.Add("Payload $payloadNumber of the profile '$(Format-ITFoundValue $profileName 80)' is not an object."); continue }
                $payloadCount++
                $type = & $text (Get-ITPropertyValue $payload 'PayloadType')
                if (-not $type) { $type = '(payload type not collected)' }
                if (-not $types.Contains($type)) { $types.Add($type) }
                $content = Get-ITPropertyValue $payload 'PayloadContent'
                # The parts of the payload that hold settings: one for each preference domain, or the payload itself.
                $parts = New-Object 'System.Collections.Generic.List[object]'
                if ($type -ceq $managedType) {
                    $byDomain = Get-ITPropertyValue $content 'PayloadContentManagedPreferences'
                    if ($byDomain -is [System.Management.Automation.PSCustomObject]) {
                        foreach ($domain in $byDomain.PSObject.Properties) {
                            $any = $false
                            if ($domain.Value -is [System.Management.Automation.PSCustomObject]) {
                                foreach ($how in $domain.Value.PSObject.Properties) {
                                    foreach ($set in (Get-ITJsonArray $how.Value)) {
                                        $settings = Get-ITPropertyValue $set 'mcx_preference_settings'
                                        if ($settings -is [System.Management.Automation.PSCustomObject]) { $parts.Add([pscustomobject]@{ Domain = [string]$domain.Name; Preference = $true; Enforcement = [string]$how.Name; Node = $settings }); $any = $true }
                                    }
                                }
                            }
                            if (-not $any) { $unrecognised.Add("The managed preferences of '$(Format-ITFoundValue $domain.Name 80)' in the profile '$(Format-ITFoundValue $profileName 80)' are not in the form this module reads (Forced, mcx_preference_settings).") }
                        }
                    }
                    elseif ($null -ne $content) { $unrecognised.Add("The payload $managedType of the profile '$(Format-ITFoundValue $profileName 80)' has no PayloadContentManagedPreferences.") }
                }
                elseif ($content -is [System.Management.Automation.PSCustomObject]) {
                    # A payload type Apple does not define is a managed preference domain of that name.
                    $parts.Add([pscustomobject]@{ Domain = $type; Preference = ($type -notmatch '^com\.apple\.' -and $type -notmatch '^\('); Enforcement = $null; Node = $content })
                }
                elseif ($null -ne $content -and -not ($content -is [string] -and $content -match '^\(not collected')) {
                    $parts.Add([pscustomobject]@{ Domain = $type; Preference = $false; Enforcement = $null; Node = [pscustomobject]@{ PayloadContent = $content } })
                }
                foreach ($part in $parts) {
                    $domain = [string]$part.Domain
                    $product = [string](Get-ITPropertyValue $preferenceNames $domain)
                    if (-not $product) { $product = [string](Get-ITPropertyValue (Get-ITPropertyValue $payloadNames $domain) 'product') }
                    if (-not $product) { $product = $domain; if ($domain -match '^com\.apple\.') { [void]$unknownTypes.Add($domain) } }
                    $link = & $reference $(if ($part.Preference -and $type -cne $managedType) { '' } else { $type })
                    foreach ($value in @(ConvertTo-ITMacSettingValue -Node $part.Node -Name '' -MaxDepth $maxDepth -MaxItems $maxItems)) {
                        # A payload that holds nothing, such as a certificate whose data the collector does not keep, has no setting to show. Its profile is still in Profiles.
                        if (-not $value.Name) { continue }
                        $profileRows++
                        $rows.Add([pscustomobject]@{
                                PSTypeName               = 'IntuneTroubleshooter.AppliedSetting'
                                Order                    = $rows.Count
                                Scope                    = $scope
                                UserSid                  = $null
                                UserName                 = $userName
                                Product                  = $product
                                Area                     = $domain
                                Setting                  = [string]$value.Name
                                CspUri                   = $null
                                PayloadType              = $type
                                PayloadIdentifier        = & $text (Get-ITPropertyValue $payload 'PayloadIdentifier')
                                PayloadDisplayName       = & $text (Get-ITPropertyValue $payload 'PayloadDisplayName')
                                PayloadUuid              = & $text (Get-ITPropertyValue $payload 'PayloadUUID')
                                Preference               = [bool]$part.Preference
                                Enforcement              = $part.Enforcement
                                Profile                  = $profileName
                                ProfileIdentifier        = $identifier
                                ProfileUuid              = $uuid
                                ProfileOrganization      = & $text (Get-ITPropertyValue $installed 'ProfileOrganization')
                                ProfileKey               = $profileKey
                                Value                    = $value.Value
                                ValueDisplay             = [string]$value.Display
                                ValueKind                = [string]$value.Kind
                                ValueCollected           = [bool]$value.Collected
                                ValueItems               = [string[]]@($value.Items)
                                ValueItemsOmitted        = [int]$value.ItemsOmitted
                                Compare                  = $value.Compare
                                DefaultValue             = $null
                                WinningSource            = $null
                                FromIntune               = $null
                                Visibility               = 'Default'
                                Result                   = 'Installed'
                                ResultText               = [string](Get-ITPropertyValue $texts 'installed')
                                OtherSources             = @()
                                ErrorCode                = $null
                                ErrorText                = $null
                                LastSetUtc               = $installedUtc
                                LastSetText              = $installedText
                                Reference                = $link
                                FindingKey               = $null
                            })
                    }
                }
            }
            $profiles.Add([pscustomobject]@{
                    PSTypeName        = 'IntuneTroubleshooter.MacProfile'
                    Scope             = $scope
                    UserName          = $userName
                    Name              = $profileName
                    Identifier        = $identifier
                    Uuid              = $uuid
                    Organization      = & $text (Get-ITPropertyValue $installed 'ProfileOrganization')
                    Description       = & $text (Get-ITPropertyValue $installed 'ProfileDescription')
                    InstalledUtc      = $installedUtc
                    InstalledText     = $installedText
                    Verification      = & $text (Get-ITPropertyValue $installed 'ProfileVerificationState')
                    RemovalDisallowed = $removalDisallowed
                    PayloadTypes      = [string[]]$types.ToArray()
                    Payloads          = $payloadNumber
                    Settings          = $profileRows
                })
        }
    }

    # The same managed preference set by more than one profile, for the same level.
    $others = { param($Row, $Group) @(foreach ($other in $Group) { if ($other.ProfileKey -cne $Row.ProfileKey) { [pscustomobject]@{ Source = [string]$other.Profile; Identifier = $other.ProfileIdentifier; Value = [string]$other.ValueDisplay } } }) }
    $named = {
        param($List)
        $names = @($List | ForEach-Object { "the profile '$($_.Source)'" } | Select-Object -Unique)
        $joined = $(if ($names.Count -gt 2) { ($names[0..($names.Count - 2)] -join ', ') + ' and ' + $names[-1] } else { $names -join ' and ' })
        $joined.Substring(0, 1).ToUpperInvariant() + $joined.Substring(1) + $(if ($names.Count -eq 1) { ' sets it' } else { ' set it' })
    }
    $groups = [ordered]@{}
    foreach ($row in $rows) {
        $key = "$($row.Scope)|$($row.UserName)|$($row.Area)|$($row.Setting)"
        if (-not $groups.Contains($key)) { $groups[$key] = New-Object 'System.Collections.Generic.List[object]' }
        $groups[$key].Add($row)
    }
    $conflicts = [ordered]@{}
    $notCompared = 0
    foreach ($key in $groups.Keys) {
        $group = $groups[$key]
        if (@($group | ForEach-Object { $_.ProfileKey } | Select-Object -Unique).Count -lt 2) { continue }
        $preference = @($group | Where-Object { -not $_.Preference }).Count -eq 0
        $comparable = @($group | Where-Object { $null -eq $_.Compare }).Count -eq 0
        $differ = $comparable -and @($group | ForEach-Object { [string]$_.Compare } | Sort-Object -Unique -CaseSensitive).Count -gt 1
        $word = $(if (-not $comparable) { 'notCompared' } elseif (-not $differ) { 'same' } elseif ($preference) { 'conflict' } else { 'combined' })
        # Several payloads of one of Apple's types are normal (certificates, privacy rules, notifications), so they are only told apart when their values were collected.
        if (-not $preference -and -not $comparable) { continue }
        if ($word -eq 'notCompared') { $notCompared++ }
        $instance = "profileConflict|$($group[0].Scope)|$($group[0].UserName)|$($group[0].Area)"
        foreach ($row in $group) {
            $list = @(& $others $row $group)
            $row.OtherSources = $list
            $row.ResultText = ([string](Get-ITPropertyValue $texts $word)).Replace('{others}', (& $named $list))
            if ($word -eq 'conflict') { $row.Result = 'Conflict'; $row.FindingKey = $instance }
        }
        if ($word -eq 'conflict') {
            if (-not $conflicts.Contains($instance)) { $conflicts[$instance] = New-Object 'System.Collections.Generic.List[object]' }
            $conflicts[$instance].Add($group)
        }
    }

    # One finding for each app (preference domain) and level with a conflict.
    $findings = New-Object 'System.Collections.Generic.List[object]'
    $words = Get-ITPropertyValue (Get-ITPropertyValue $catalog 'findings') 'conflict'
    $references = @(foreach ($name in @(Get-ITPropertyList $words 'references')) {
            $item = Get-ITPropertyValue (Get-ITPropertyValue $catalog 'references') ([string]$name)
            if ($null -ne $item) { [pscustomobject]@{ title = [string]$item.title; url = [string]$item.url } }
        })
    foreach ($instance in $conflicts.Keys) {
        $sets = $conflicts[$instance]
        $first = $sets[0][0]
        $settingNames = @($sets | ForEach-Object { [string]$_[0].Setting })
        $profileNames = @($sets | ForEach-Object { $_ | ForEach-Object { [string]$_.Profile } } | Select-Object -Unique)
        $profileKeys = @($sets | ForEach-Object { $_ | ForEach-Object { [string]$_.ProfileKey } } | Select-Object -Unique)
        $level = $(if ($first.Scope -eq 'User') { "the user $($first.UserName)" } else { 'the device' })
        $what = $(if ($settingNames.Count -eq 1) { "the setting $($settingNames[0])" } else { "$($settingNames.Count) settings ($((@($settingNames | Select-Object -First 8)) -join ', ')$(if ($settingNames.Count -gt 8) { ' and more' }))" })
        $fill = {
            param([string] $Template)
            $Template.Replace('{setting}', $settingNames[0]).Replace('{count}', [string]$settingNames.Count).Replace('{product}', [string]$first.Product).Replace('{profiles}', [string]$profileKeys.Count).Replace('{names}', (($profileNames | ForEach-Object { "'$_'" }) -join ', ')).Replace('{what}', $what).Replace('{domain}', [string]$first.Area).Replace('{level}', $level)
        }
        $findings.Add([pscustomobject]@{
                PSTypeName      = 'IntuneTroubleshooter.FactFinding'
                Id              = "Profiles.Conflict.$($first.Area)$(if ($first.Scope -eq 'User') { '.User' })"
                Category        = 'Profiles'
                Title           = & $fill ([string](Get-ITPropertyValue $words $(if ($settingNames.Count -eq 1) { 'titleOne' } else { 'titleMany' })))
                Severity        = [string](Get-ITPropertyValue $words 'severity')
                Confidence      = [string](Get-ITPropertyValue $words 'confidence')
                Summary         = & $fill ([string](Get-ITPropertyValue $words 'summary'))
                Cause           = $null
                Mark            = 'Documented'
                Recommendations = [string[]]@([string](Get-ITPropertyValue $words 'recommendation'))
                References      = $references
                Evidence        = @(foreach ($set in @($sets | Select-Object -First 20)) {
                        [pscustomobject]@{
                            PSTypeName    = 'IntuneTroubleshooter.Evidence'
                            SourceFile    = $read.Path
                            Record        = $null
                            Timestamp     = $result.CollectedUtc
                            TimeBasis     = 'Utc'
                            EventId       = $null
                            CorrelationId = $null
                            Excerpt       = "$($set[0].Area) $($set[0].Setting): " + ((@($set | ForEach-Object { "'$($_.Profile)' sets $($_.ValueDisplay)" })) -join '; ')
                        }
                    })
                Setting         = $null
                InstanceKey     = $instance
                Subject         = [string]$first.Product
                Problem         = New-ITFindingProblem ([string](Get-ITPropertyValue $words 'problem')) ([string](Get-ITPropertyValue $words 'problems'))
                ErrorCode       = $null
            })
    }

    foreach ($type in $unknownTypes) { $unrecognised.Add("Payload type '$(Format-ITFoundValue $type 80)' is not in this module's list of Apple's payloads (SettingsMac.json), so its settings are grouped under the type itself.") }
    $ordered = @($rows | Sort-Object -Property @{ Expression = { $_.Product } }, @{ Expression = { $_.Area } }, @{ Expression = { $_.Setting } }, @{ Expression = { $_.Scope } }, @{ Expression = { $_.Profile } }, @{ Expression = { $_.Order } })
    foreach ($row in $ordered) { $row.PSObject.Properties.Remove('Compare'); $row.PSObject.Properties.Remove('ProfileKey'); $row.PSObject.Properties.Remove('Order') }
    $result.Settings = $ordered
    $result.Profiles = $profiles.ToArray()
    $result.ProfileSummary = [pscustomobject]@{
        Profiles           = $profiles.Count
        DeviceProfiles     = @($profiles | Where-Object { $_.Scope -eq 'Device' }).Count
        UserProfiles       = @($profiles | Where-Object { $_.Scope -eq 'User' }).Count
        Payloads           = $payloadCount
        Settings           = $ordered.Count
        ValuesNotCollected = @($ordered | Where-Object { -not $_.ValueCollected }).Count
        Conflicts          = @($ordered | Where-Object { $_.Result -eq 'Conflict' }).Count
        NotCompared        = $notCompared
    }
    $result.Unrecognised = [string[]]$unrecognised.ToArray()
    $result.Findings = $findings.ToArray()
    $result.Problems = $problems.ToArray()
    $result
}
