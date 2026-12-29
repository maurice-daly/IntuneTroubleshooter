function ConvertTo-ITAppliedSetting {
    <#
    .SYNOPSIS
        Builds the applied settings records from MDMDiagReport.xml, the Admin log events and the node cache, as
        docs/design/SettingsView.md specifies.
    .DESCRIPTION
        One record per (scope, area, setting) found in any source. The policy store (PolicyManager in the XML) is the
        authority and events explain it; the result is the first rule of SettingsView.md (Result) that matches. Provisioning
        knobs (area 'knobs') are left out and counted. Noise events (FakePolicy ADMX check, DMClient CertPinning) are
        counted, not attached.

        What this module does not recognise is never guessed and never stops the build: an unknown enrollment type, a
        scope that is neither 'device' nor a SID, a companion element with an unknown suffix, an event whose data fields
        are not the layout Settings.json gives, or a value that does not parse is listed in Unrecognised (and on the
        record, in Flags) with what was found.

        Loops over XML elements and events make few calls per item (DEVELOPING.md, performance); metadata is read only
        for the areas that hold settings.
    .OUTPUTS
        IntuneTroubleshooter.AppliedSettings: Evidence (Read or NoEvidence), Reason, AsOf, Settings, Groups, Summary,
        OtherFailures, UserRightsEvents, Findings, Unrecognised.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseLiteralInitializerForHashtable', '', Justification = 'Keys are compared without regard to case on purpose, with an explicit comparer.')]
    [CmdletBinding()]
    param(
        [AllowNull()] $Report,
        [AllowNull()][string] $ReportFile,
        [AllowNull()][AllowEmptyCollection()][object[]] $Events,
        [AllowNull()][AllowEmptyCollection()][object[]] $NodeCache,
        [Parameter(Mandatory)] $Catalog,
        [Parameter(Mandatory)] $Areas,
        $LogFirstUtc,
        $LogLastUtc,
        [switch] $LogPresent
    )
    $notes = New-Object 'System.Collections.Generic.List[string]'
    $noteCounts = New-Object System.Collections.Hashtable ([System.StringComparer]::Ordinal)
    $addNote = { param([string] $Text) if ($null -eq $noteCounts[$Text]) { $noteCounts[$Text] = 1; $notes.Add($Text) } else { $noteCounts[$Text] += 1 } }
    $ignoreCase = [System.StringComparer]::OrdinalIgnoreCase
    $excluded = New-Object System.Collections.Hashtable ($ignoreCase)
    foreach ($area in $Catalog.excludedAreas) { $excluded[[string]$area] = $true }
    $excludedCount = 0
    $companionPattern = '^(?<base>.+?)(?<suffix>' + ((@($Catalog.companions) | ForEach-Object { [regex]::Escape([string]$_) }) -join '|') + ')$'
    $listSuffix = [string]$Catalog.listSetSuffix
    $separator = [string][char][int]$Catalog.listSeparator
    $sidPattern = [string]$Catalog.userScopePattern
    $deviceScopes = New-Object System.Collections.Hashtable ($ignoreCase)
    foreach ($scope in $Catalog.deviceScopes) { $deviceScopes[[string]$scope] = $true }

    $records = New-Object 'System.Collections.Generic.Dictionary[string,object]' ($ignoreCase)
    $bySetting = New-Object 'System.Collections.Generic.Dictionary[string,object]' ($ignoreCase)
    $resolveScope = {
        param([string] $Text)
        $value = $Text.Trim()
        if ($deviceScopes[$value]) { return @{ Key = 'device'; Scope = 'Device'; Sid = $null } }
        if ($value -match $sidPattern) { return @{ Key = $value.ToUpperInvariant(); Scope = 'User'; Sid = $value.ToUpperInvariant() } }
        & $addNote "Scope '$(Format-ITFoundValue $value)' is neither 'device' nor a SID."
        @{ Key = "unrecognised:$value"; Scope = 'Unrecognised scope'; Sid = $null }
    }
    $getRecord = {
        param($ScopeInfo, [string] $Area, [string] $Setting)
        $key = "$($ScopeInfo.Key)|$Area|$Setting"
        $record = $null
        if ($records.TryGetValue($key, [ref] $record)) { return $record }
        $record = @{
            Key = $key; ScopeKey = $ScopeInfo.Key; Scope = $ScopeInfo.Scope; UserSid = $ScopeInfo.Sid; Area = $Area; Setting = $Setting
            InCurrent = $false; CurrentValue = $null; HasCurrentValue = $false; Winner = $null; ProviderSet = $null; AdmxInstance = $null
            LastWrite = $false; Dirty = $null; ListSet = (New-Object 'System.Collections.Generic.List[string]')
            Flags = (New-Object 'System.Collections.Generic.List[string]'); Sources = (New-Object 'System.Collections.Generic.List[object]')
            Events = (New-Object 'System.Collections.Generic.List[object]'); Expected = $null; ExpectedUri = $null; HasExpected = $false
            Origin = 'Store'
        }
        $records[$key] = $record
        $settingKey = "$Area|$Setting"
        $list = $null
        if (-not $bySetting.TryGetValue($settingKey, [ref] $list)) { $list = New-Object 'System.Collections.Generic.List[object]'; $bySetting[$settingKey] = $list }
        $list.Add($record)
        $record
    }

    $root = $null
    if ($Report -is [System.Xml.XmlDocument]) { $root = $Report.DocumentElement }
    $enrollments = @{}
    $policyManager = $null
    if ($null -ne $root) {
        $enrollments = Get-ITSettingSourceName -Root $root -Catalog $Catalog -Notes $notes
        $policyManager = $root.SelectSingleNode('PolicyManager')
        if ($null -eq $policyManager) { & $addNote 'MDMDiagReport.xml has no PolicyManager element, so the policy store could not be read.' }
    }
    $sourceName = {
        param([string] $Id)
        if (-not $Id) { return 'Not recorded' }
        $info = $enrollments[$Id.Trim('{', '}').ToUpperInvariant()]
        if ($null -eq $info) { return 'Unknown source' }
        $info.Name
    }
    $isIntune = {
        param([string] $Id)
        if (-not $Id) { return $null }
        $info = $enrollments[$Id.Trim('{', '}').ToUpperInvariant()]
        if ($null -eq $info) { return $null }
        $info.Intune
    }

    # --- ConfigSource: what each configuration source set. ---
    $multiSource = 0
    if ($null -ne $policyManager) {
        foreach ($configSource in @($policyManager.SelectNodes('ConfigSource'))) {
            $idNode = $configSource.SelectSingleNode('EnrollmentId')
            $enrollmentId = $(if ($null -ne $idNode) { $idNode.InnerText.Trim().Trim('{', '}').ToUpperInvariant() })
            if (-not $enrollmentId) { & $addNote 'A ConfigSource element has no EnrollmentId; its settings were not read.'; continue }
            foreach ($scopeNode in @($configSource.SelectNodes('PolicyScope'))) {
                $scopeText = $scopeNode.SelectSingleNode('PolicyScope')
                if ($null -eq $scopeText) { & $addNote 'A ConfigSource PolicyScope has no scope text; its settings were not read.'; continue }
                $scopeInfo = & $resolveScope $scopeText.InnerText
                foreach ($areaNode in @($scopeNode.SelectNodes('Area'))) {
                    $areaNameNode = $areaNode.SelectSingleNode('PolicyAreaName')
                    if ($null -eq $areaNameNode -or -not $areaNameNode.InnerText.Trim()) { & $addNote 'A ConfigSource Area has no PolicyAreaName; its settings were not read.'; continue }
                    $areaName = $areaNameNode.InnerText.Trim()
                    if ($excluded[$areaName]) { $excludedCount++; continue }
                    $values = New-Object System.Collections.Hashtable ($ignoreCase)
                    $lastWrites = New-Object System.Collections.Hashtable ($ignoreCase)
                    $lists = New-Object 'System.Collections.Generic.List[object]'
                    $otherCompanions = New-Object 'System.Collections.Generic.List[object]'
                    foreach ($child in $areaNode.ChildNodes) {
                        if ($child.NodeType -ne [System.Xml.XmlNodeType]::Element) { continue }
                        $name = $child.LocalName
                        if ($name -eq 'PolicyAreaName') { continue }
                        if ($name.EndsWith($listSuffix, [System.StringComparison]::Ordinal)) { $lists.Add($child); continue }
                        if ($name -match $companionPattern) {
                            if ($Matches['suffix'] -eq '_LastWrite') { $lastWrites[$Matches['base']] = $true }
                            else { $otherCompanions.Add(@($Matches['base'], $Matches['suffix'], $child.InnerText)) }
                            continue
                        }
                        $values[$name] = $child.InnerText
                    }
                    $names = New-Object System.Collections.Hashtable ($ignoreCase)
                    foreach ($name in $values.Keys) { $names[$name] = $true }
                    foreach ($name in $lastWrites.Keys) { $names[$name] = $true }
                    $entries = @{}
                    foreach ($name in @($names.Keys)) {
                        $record = & $getRecord $scopeInfo $areaName $name
                        $entry = [pscustomobject]@{ EnrollmentId = $enrollmentId; Value = $values[$name]; HasValue = $values.ContainsKey($name); LastWrite = [bool]$lastWrites[$name]; ListItems = (New-Object 'System.Collections.Generic.List[string]') }
                        $record.Sources.Add($entry)
                        $entries[$name.ToLowerInvariant()] = $entry
                    }
                    foreach ($item in $otherCompanions) {
                        $record = & $getRecord $scopeInfo $areaName $item[0]
                        $record.Flags.Add("ConfigSource $($item[1]) = $(Format-ITFoundValue $item[2])")
                    }
                    foreach ($child in $lists) {
                        $name = $child.LocalName
                        $best = $null
                        foreach ($candidate in $names.Keys) { if ($name.StartsWith("${candidate}_", [System.StringComparison]::OrdinalIgnoreCase) -and ($null -eq $best -or $candidate.Length -gt $best.Length)) { $best = $candidate } }
                        if ($null -eq $best) { & $addNote "List element '$(Format-ITFoundValue $name)' in ConfigSource area '$(Format-ITFoundValue $areaName)' matches no setting of the area."; continue }
                        $entries[$best.ToLowerInvariant()].ListItems.Add($child.InnerText)
                    }
                }
            }
        }
    }

    # --- CurrentPolicies: the merged result and its companions. ---
    if ($null -ne $policyManager) {
        foreach ($current in @($policyManager.SelectNodes('CurrentPolicies'))) {
            $scopeText = $current.SelectSingleNode('PolicyScope')
            if ($null -eq $scopeText) { & $addNote 'A CurrentPolicies element has no PolicyScope; its settings were not read.'; continue }
            $scopeInfo = & $resolveScope $scopeText.InnerText
            foreach ($valuesNode in @($current.SelectNodes('CurrentPolicyValues'))) {
                $areaNameNode = $valuesNode.SelectSingleNode('PolicyAreaName')
                if ($null -eq $areaNameNode -or -not $areaNameNode.InnerText.Trim()) { & $addNote 'A CurrentPolicyValues element has no PolicyAreaName; its settings were not read.'; continue }
                $areaName = $areaNameNode.InnerText.Trim()
                if ($excluded[$areaName]) { $excludedCount++; continue }
                $plain = New-Object System.Collections.Hashtable ($ignoreCase)
                $companions = New-Object 'System.Collections.Generic.List[object]'
                $lists = New-Object 'System.Collections.Generic.List[object]'
                foreach ($child in $valuesNode.ChildNodes) {
                    if ($child.NodeType -ne [System.Xml.XmlNodeType]::Element) { continue }
                    $name = $child.LocalName
                    if ($name -eq 'PolicyAreaName') { continue }
                    if ($name.EndsWith($listSuffix, [System.StringComparison]::Ordinal)) { $lists.Add($child); continue }
                    if ($name -match $companionPattern) { $companions.Add(@($Matches['base'], $Matches['suffix'], $child.InnerText)); continue }
                    $plain[$name] = $child.InnerText
                }
                $bases = New-Object System.Collections.Hashtable ($ignoreCase)
                foreach ($item in $companions) { $bases[$item[0]] = $true }
                # A plain element named <setting>_<something>, where <setting> has companions and the element has none of
                # its own, is a companion with a suffix this module does not know: kept in Flags, not read as a setting.
                foreach ($name in @($plain.Keys)) {
                    if ($bases[$name]) { continue }
                    $owner = $null
                    foreach ($base in $bases.Keys) { if ($name.StartsWith("${base}_", [System.StringComparison]::OrdinalIgnoreCase) -and ($null -eq $owner -or $base.Length -gt $owner.Length)) { $owner = $base } }
                    if ($null -ne $owner) {
                        $record = & $getRecord $scopeInfo $areaName $owner
                        $suffix = $name.Substring($owner.Length)
                        $record.Flags.Add("Unrecognised companion $suffix = $(Format-ITFoundValue $plain[$name])")
                        & $addNote "Unrecognised companion suffix '$(Format-ITFoundValue $suffix)' in CurrentPolicies."
                        $plain.Remove($name)
                    }
                }
                foreach ($name in @($plain.Keys)) {
                    $record = & $getRecord $scopeInfo $areaName $name
                    $record.InCurrent = $true
                    $record.CurrentValue = $plain[$name]
                    $record.HasCurrentValue = $true
                }
                foreach ($item in $companions) {
                    $record = & $getRecord $scopeInfo $areaName $item[0]
                    $record.InCurrent = $true
                    switch ($item[1]) {
                        '_WinningProvider' { $record.Winner = $item[2].Trim().Trim('{', '}').ToUpperInvariant() }
                        '_ProviderSet' { $record.ProviderSet = $item[2] }
                        '_ADMXInstanceData' { $record.AdmxInstance = $item[2] }
                        '_LastWrite' { $record.LastWrite = $true }
                        '_Dirty' { $record.Dirty = $item[2] }
                    }
                    $record.Flags.Add("$($item[1]) = $(Format-ITFoundValue $item[2])")
                }
                $known = @($plain.Keys) + @($bases.Keys)
                foreach ($child in $lists) {
                    $name = $child.LocalName
                    $best = $null
                    foreach ($candidate in $known) { if ($name.StartsWith("${candidate}_", [System.StringComparison]::OrdinalIgnoreCase) -and ($null -eq $best -or $candidate.Length -gt $best.Length)) { $best = $candidate } }
                    if ($null -eq $best) { & $addNote "List element '$(Format-ITFoundValue $name)' in area '$(Format-ITFoundValue $areaName)' matches no setting of the area."; continue }
                    $record = & $getRecord $scopeInfo $areaName $best
                    $record.ListSet.Add($child.InnerText)
                    $record.Flags.Add("$($name.Substring($best.Length)) (list)")
                }
            }
        }
    }

    # --- Metadata, for the areas that hold settings only. ---
    $wanted = New-Object System.Collections.Hashtable ($ignoreCase)
    foreach ($record in $records.Values) { $wanted["$($record.Area)|$($record.Setting)"] = $true; $wanted[$record.Area] = $true }
    $metadata = New-Object System.Collections.Hashtable ($ignoreCase)
    $knownPolicies = 0
    $ingestedPolicies = 0
    $apps = New-Object System.Collections.Hashtable ($ignoreCase)
    if ($null -ne $root) {
        $knownPolicies = $root.SelectNodes('PolicyManagerMeta/AreaMetadata/PolicyMetadata').Count
        $fields = 'value', 'allowedValues', 'lowrange', 'highrange', 'mergealgorithm', 'policytype', 'RegKeyPathRedirect', 'grouppolicypath', 'grouppolicyname', 'GPBlockingRegKeyPath', 'GPBlockingRegValueName'
        foreach ($areaNode in @($root.SelectNodes('PolicyManagerMeta/AreaMetadata'))) {
            $nameNode = $areaNode.SelectSingleNode('PolicyAreaName')
            if ($null -eq $nameNode -or -not $wanted[$nameNode.InnerText.Trim()]) { continue }
            $areaName = $nameNode.InnerText.Trim()
            foreach ($policy in @($areaNode.SelectNodes('PolicyMetadata'))) {
                $policyName = $policy.SelectSingleNode('PolicyName')
                if ($null -eq $policyName -or -not $wanted["$areaName|$($policyName.InnerText.Trim())"]) { continue }
                $entry = @{}
                foreach ($field in $fields) { $node = $policy.SelectSingleNode($field); if ($null -ne $node) { $entry[$field] = $node.InnerText } }
                $metadata["$areaName|$($policyName.InnerText.Trim())"] = $entry
            }
        }
        if ($null -ne $policyManager) {
            $ingestedPolicies = $policyManager.SelectNodes('IngestedADMXPolicyMetaData/AreaName/PolicyMetadata').Count
            foreach ($areaNode in @($policyManager.SelectNodes('IngestedADMXPolicyMetaData/AreaName'))) {
                $nameNode = $areaNode.SelectSingleNode('ADMXIngestedAreaName')
                if ($null -eq $nameNode -or -not $wanted[$nameNode.InnerText.Trim()]) { continue }
                $areaName = $nameNode.InnerText.Trim()
                foreach ($policy in @($areaNode.SelectNodes('PolicyMetadata'))) {
                    $policyName = $policy.SelectSingleNode('PolicyName')
                    if ($null -eq $policyName -or -not $wanted["$areaName|$($policyName.InnerText.Trim())"]) { continue }
                    $file = $policy.SelectSingleNode('SourceAdmxFile')
                    $entry = @{ SourceAdmxFile = $(if ($null -ne $file) { $file.InnerText }) }
                    foreach ($field in 'MergeAlgorithm', 'PolicyType', 'RegKeyPathRedirect') { $node = $policy.SelectSingleNode($field); if ($null -ne $node) { $entry[$field] = $node.InnerText } }
                    $metadata["$areaName|$($policyName.InnerText.Trim())"] = $entry
                }
            }
            foreach ($appNode in @($policyManager.SelectNodes('IngestedADMXInstallData/ADMXIngestedAppName'))) {
                $name = $appNode.SelectSingleNode('AppName')
                if ($null -eq $name) { continue }
                $type = $appNode.SelectSingleNode('ADMXIngestedSettingType/SettingType')
                $file = $appNode.SelectSingleNode('ADMXIngestedSettingType/ADMXIngestedFileID')
                $read = { param($Node, [string] $Name) if ($null -ne $Node) { $child = $Node.SelectSingleNode($Name); if ($null -ne $child) { $child.InnerText } } }
                $apps[$name.InnerText.Trim()] = [pscustomobject]@{
                    AppName     = $name.InnerText.Trim()
                    SettingType = $(if ($null -ne $type) { $type.InnerText })
                    FileUid     = & $read $file 'FileUID'
                    Ingested    = & $read $file 'StartDateTime'
                    Status      = & $read $file 'Status'
                    PolicyCount = & $read $file 'PolicyCount'
                }
            }
        }
    }

    # --- Admin log events. In file order: the order of the records, which stays right when the clock jumps. ---
    $layouts = @{}
    foreach ($property in $Catalog.events.PSObject.Properties) {
        $map = @{}
        foreach ($field in $property.Value.fields.PSObject.Properties) { $map[$field.Name] = [string]$field.Value }
        $layouts[[int]$property.Name] = @{ Kind = [string]$property.Value.kind; Fields = $map }
    }
    $noise = @(foreach ($rule in $Catalog.noise) { @{ Id = [int]$rule.id; Uri = [string]$rule.uri; HResult = $(if ($rule.hresult) { ([string]$rule.hresult).ToLowerInvariant() }); Label = [string]$rule.label } })
    $noiseCounts = [ordered]@{}
    foreach ($rule in $noise) { $noiseCounts[$rule.Label] = 0 }
    $uriPattern = [string]$Catalog.cspUri.pattern
    $byKey = New-Object 'System.Collections.Generic.Dictionary[string,object]' ($ignoreCase)
    $keyOrder = New-Object 'System.Collections.Generic.List[string]'
    # The scope, area and setting of each key, kept as found: a name from the log can hold the '|' of the key.
    $keyParts = New-Object 'System.Collections.Generic.Dictionary[string,object]' ($ignoreCase)
    $otherFailures = New-Object 'System.Collections.Generic.Dictionary[string,object]' ($ignoreCase)
    $rightsEvents = New-Object 'System.Collections.Generic.Dictionary[string,object]' ($ignoreCase)
    $badLayout = @{}
    $excludedEvents = 0
    $index = 0
    foreach ($logEvent in @($Events)) {
        $index++
        $data = $logEvent.Data
        if ($null -eq $data) { continue }
        $id = [int]$data['EventID']
        $layout = $layouts[$id]
        if ($null -eq $layout) { continue }
        $fieldValues = $data['Fields']
        $values = @{}
        $missing = $null
        foreach ($pair in $layout.Fields.GetEnumerator()) {
            $text = $null
            if ($null -ne $fieldValues) { $text = $fieldValues[$pair.Value] }
            if ($null -eq $text) { $missing = $pair.Value; break }
            $values[$pair.Key] = [string]$text
        }
        if ($null -ne $missing) {
            $badLayout[$id] = 1 + [int]$badLayout[$id]
            if ($badLayout[$id] -eq 1) { & $addNote "Event $id has no data field '$missing', so the layout Settings.json gives for it does not match; such events were not read." }
            continue
        }
        $hresult = $null
        if ($values.ContainsKey('hresult')) {
            $raw = $values['hresult'].Trim()
            if ($raw -match '^0[xX]([0-9a-fA-F]{1,8})$') { $hresult = '0x' + $Matches[1].ToLowerInvariant().PadLeft(8, '0') }
            else { $hresult = $raw; & $addNote "Event $id has an HRESULT '$(Format-ITFoundValue $raw)' that is not a hexadecimal number." }
        }
        $kind = $layout.Kind
        $area = $null
        $setting = $null
        $scopeKey = '*'
        if ($kind -eq 'UserRightsFailure') {
            $groupKey = "$($values['right'])|$($values['account'])|$($values['sid'])|$hresult"
            $group = $null
            if (-not $rightsEvents.TryGetValue($groupKey, [ref] $group)) {
                $group = @{ Right = $values['right']; Account = $values['account']; Sid = $values['sid']; HResult = $hresult; Count = 0; First = $null; Last = $null; FirstEvent = $logEvent; LastEvent = $null }
                $rightsEvents[$groupKey] = $group
            }
            $group.Count++
            if ($null -ne $logEvent.TimestampUtc) { if ($null -eq $group.First) { $group.First = $logEvent.TimestampUtc }; $group.Last = $logEvent.TimestampUtc }
            $group.LastEvent = $logEvent
            continue
        }
        if ($kind -eq 'CommandFailure') {
            $uri = $values['uri']
            $isNoise = $false
            foreach ($rule in $noise) {
                if ($rule.Id -eq $id -and $uri -match $rule.Uri -and ($null -eq $rule.HResult -or $rule.HResult -eq $hresult)) { $noiseCounts[$rule.Label] += 1; $isNoise = $true; break }
            }
            if ($isNoise) { continue }
            $match = [regex]::Match($uri, $uriPattern)
            if (-not $match.Success) {
                $failure = $null
                $failureKey = "$uri|$hresult"
                if (-not $otherFailures.TryGetValue($failureKey, [ref] $failure)) {
                    $failure = @{ Uri = $uri; Csp = $values['csp']; HResult = $hresult; Count = 0; First = $null; Last = $null; LastEvent = $null; EventIds = (New-Object System.Collections.Generic.List[int]) }
                    $otherFailures[$failureKey] = $failure
                }
                $failure.Count++
                if (-not $failure.EventIds.Contains($id)) { $failure.EventIds.Add($id) }
                if ($null -ne $logEvent.TimestampUtc) { if ($null -eq $failure.First) { $failure.First = $logEvent.TimestampUtc }; $failure.Last = $logEvent.TimestampUtc }
                $failure.LastEvent = $logEvent
                continue
            }
            $area = $match.Groups['area'].Value
            $setting = $match.Groups['setting'].Value
            $scopeKey = $(if ($match.Groups['scope'].Value -eq 'User') { 'user*' } else { 'device' })
        }
        else {
            $area = $values['area']
            $setting = $values['policy']
            if ($values.ContainsKey('user')) {
                $userText = $values['user'].Trim()
                if ($deviceScopes[$userText]) { $scopeKey = 'device' }
                elseif ($userText -match $sidPattern) { $scopeKey = $userText.ToUpperInvariant() }
                elseif ($userText) { $scopeKey = "unrecognised:$userText"; & $addNote "Event $id names the scope '$(Format-ITFoundValue $userText)', which is neither 'Device' nor a SID." }
            }
        }
        if (-not $area -or -not $setting) { & $addNote "Event $id names no area or setting."; continue }
        if ($excluded[$area]) { $excludedEvents++; continue }
        $enrollmentType = $null
        if ($values.ContainsKey('enrollmentType') -and $values['enrollmentType'] -match '^0[xX]([0-9a-fA-F]{1,8})$') { $enrollmentType = [Convert]::ToInt32($Matches[1], 16) }
        $value = $null
        if ($values.ContainsKey('value')) {
            $value = $values['value']
            if ($id -eq 813 -and $value -match '^0[xX]([0-9a-fA-F]{1,8})$') { $value = [string][Convert]::ToUInt32($Matches[1], 16) }
        }
        $entry = @{
            Order = $index; Id = $id; Kind = $kind; TimeUtc = $logEvent.TimestampUtc; Record = $logEvent.Record; HResult = $hresult; Value = $value
            Enrollment = $(if ($values.ContainsKey('enrollment')) { $values['enrollment'].Trim().Trim('{', '}').ToUpperInvariant() }); EnrollmentType = $enrollmentType; Event = $logEvent
        }
        $key = "$scopeKey|$area|$setting"
        $list = $null
        if (-not $byKey.TryGetValue($key, [ref] $list)) { $list = New-Object 'System.Collections.Generic.List[object]'; $byKey[$key] = $list; $keyOrder.Add($key); $keyParts[$key] = [string[]]@($scopeKey, $area, $setting) }
        $list.Add($entry)
    }
    foreach ($id in @($badLayout.Keys | Sort-Object)) { if ($badLayout[$id] -gt 1) { & $addNote "$($badLayout[$id]) event(s) $id were not read: their data fields are not the layout Settings.json gives." } }

    # Attach events: to the record of their scope; a user URI with no SID to every user record of the setting; an event
    # with no scope to every record of the setting. With no record, the setting is one the store does not hold.
    foreach ($pass in 'specific', 'user', 'any') {
        foreach ($key in $keyOrder) {
            $parts = $keyParts[$key]
            $scopeKey = $parts[0]
            $isPass = $(if ($scopeKey -eq 'user*') { 'user' } elseif ($scopeKey -eq '*') { 'any' } else { 'specific' })
            if ($isPass -ne $pass) { continue }
            $targets = @()
            if ($pass -eq 'specific') {
                $scopeInfo = $(if ($scopeKey -eq 'device') { @{ Key = 'device'; Scope = 'Device'; Sid = $null } } elseif ($scopeKey.StartsWith('unrecognised:')) { @{ Key = $scopeKey; Scope = 'Unrecognised scope'; Sid = $null } } else { @{ Key = $scopeKey; Scope = 'User'; Sid = $scopeKey } })
                $record = $null
                if (-not $records.TryGetValue("$scopeKey|$($parts[1])|$($parts[2])", [ref] $record)) { $record = & $getRecord $scopeInfo $parts[1] $parts[2]; $record.Origin = 'Events' }
                $targets = @($record)
            }
            else {
                $list = $null
                if ($bySetting.TryGetValue("$($parts[1])|$($parts[2])", [ref] $list)) {
                    $targets = @(foreach ($record in $list) { if ($pass -eq 'any' -or $record.Scope -eq 'User') { $record } })
                }
                if ($targets.Count -eq 0) {
                    $scopeInfo = $(if ($pass -eq 'user') { @{ Key = 'user'; Scope = 'User'; Sid = $null } } else { @{ Key = 'notrecorded'; Scope = 'Not recorded'; Sid = $null } })
                    $record = & $getRecord $scopeInfo $parts[1] $parts[2]
                    $record.Origin = 'Events'
                    $targets = @($record)
                }
            }
            foreach ($record in $targets) { foreach ($entry in $byKey[$key]) { $record.Events.Add($entry) } }
        }
    }

    # --- Node cache: the value Intune expects at each Policy CSP URI. ---
    $cacheOnlyEmpty = 0
    $cacheOther = 0
    foreach ($node in @($NodeCache)) {
        if ($null -eq $node) { continue }
        $match = [regex]::Match([string]$node.Uri, $uriPattern)
        if (-not $match.Success) { $cacheOther++; continue }
        $area = $match.Groups['area'].Value
        $setting = $match.Groups['setting'].Value
        if ($excluded[$area]) { continue }
        $scope = $match.Groups['scope'].Value
        # No scope: device. The Policy CSP article says the Device/ part may be left out for device-wide settings.
        $targets = @()
        $list = $null
        if ($bySetting.TryGetValue("$area|$setting", [ref] $list)) {
            $targets = @(foreach ($record in $list) { if (($scope -eq 'User' -and $record.Scope -eq 'User') -or ($scope -ne 'User' -and $record.Scope -eq 'Device')) { $record } })
        }
        if ($targets.Count -eq 0) {
            if (-not $node.Expected) { $cacheOnlyEmpty++; continue }
            $scopeInfo = $(if ($scope -eq 'User') { @{ Key = 'user'; Scope = 'User'; Sid = $null } } else { @{ Key = 'device'; Scope = 'Device'; Sid = $null } })
            $record = & $getRecord $scopeInfo $area $setting
            $record.Origin = 'NodeCache'
            $targets = @($record)
        }
        foreach ($record in $targets) { $record.Expected = $node.Expected; $record.ExpectedUri = $node.Uri; $record.HasExpected = $true }
    }

    # --- One record per setting. ---
    $hresults = $Catalog.hresults
    $rights = $Catalog.userRights
    $failureKinds = @{ MergeFailure = $true; SetFailure = $true; CommandFailure = $true; LicenceRejected = $true }
    $logStart = $(if ($null -ne $LogFirstUtc) { ([datetime]$LogFirstUtc).ToString("yyyy-MM-dd HH:mm 'UTC'", [cultureinfo]::InvariantCulture) })
    $reportName = $(if ($ReportFile) { $ReportFile } else { 'MDMDiagReport.xml' })
    $findings = New-Object 'System.Collections.Generic.List[object]'
    # The latest of some events: the one written last (Order, file order), not the latest time.
    $latest = { param($Items) $best = $null; foreach ($item in $Items) { if ($null -eq $best -or $item.Order -gt $best.Order) { $best = $item } }; $best }
    $settings = foreach ($record in $records.Values) {
        $winner = $record.Winner
        $winnerInfo = $(if ($winner) { $enrollments[$winner] })
        if ($winner -and $null -eq $winnerInfo) { $record.Flags.Add("Winning provider $winner is not an enrollment in the report.") }
        $winnerEntry = $null
        foreach ($entry in $record.Sources) { if ($winner -and $entry.EnrollmentId -eq $winner -and $entry.HasValue) { $winnerEntry = $entry; break } }
        $failures = @(foreach ($entry in $record.Events) { if ($failureKinds[$entry.Kind]) { $entry } })
        $sets = @(foreach ($entry in $record.Events) { if ($entry.Kind -eq 'Set') { $entry } })
        $deletes = @(foreach ($entry in $record.Events) { if ($entry.Kind -eq 'Delete') { $entry } })
        $latestFailure = & $latest $failures
        $latestSet = & $latest $sets
        $latestDelete = & $latest $deletes
        # The last of them in file order: what the state of a finding about the setting rests on (Merge-ITFactFinding).
        $latestEvent = & $latest @(foreach ($entry in @($latestFailure, $latestSet, $latestDelete)) { if ($null -ne $entry) { $entry } })

        # Value: the winning source's, else the merged one, else the latest set event's.
        $value = $null
        $valueSource = $null
        if ($null -ne $winnerEntry) { $value = $winnerEntry.Value; $valueSource = 'ConfigSource (winning provider)' }
        elseif ($record.HasCurrentValue) { $value = $record.CurrentValue; $valueSource = 'CurrentPolicies' }
        elseif ($null -ne $latestSet -and $null -ne $latestSet.Value) { $value = $latestSet.Value; $valueSource = "Event $($latestSet.Id)" }
        if ($null -ne $winnerEntry -and $record.HasCurrentValue -and $record.CurrentValue -ne $winnerEntry.Value) { $record.Flags.Add('The CurrentPolicies value differs from the winning provider''s value.') }
        $formatted = Format-ITSettingValue -Value $value -Area $record.Area -Catalog $Catalog -Admx:($null -ne $record.AdmxInstance -or $record.Area.Contains('~'))
        foreach ($flag in $formatted.Flags) { $record.Flags.Add($flag) }
        if ($formatted.Format -eq 'Unrecognised format') { & $addNote 'A setting value of an ADMX-backed setting is not an ADMX value this module reads; it is shown as found.' }
        $listItems = @(foreach ($text in $record.ListSet) { , [string[]]$text.Split([string[]]@($separator), [System.StringSplitOptions]::None) })

        $intuneSource = $null
        foreach ($entry in $record.Sources) { if ($entry.HasValue -and (& $isIntune $entry.EnrollmentId)) { $intuneSource = $entry; break } }
        $others = @(foreach ($entry in $record.Sources) {
                if ($entry.EnrollmentId -eq $winner -or -not $entry.HasValue) { continue }
                [pscustomobject]@{ Source = (& $sourceName $entry.EnrollmentId); SourceId = $entry.EnrollmentId; Value = $entry.Value; SameAsWinner = ($null -ne $winnerEntry -and $entry.Value -eq $winnerEntry.Value) }
            })
        $valuedSources = @($record.Sources | Where-Object { $_.HasValue }).Count
        if ($valuedSources -gt 1) { $multiSource++ }

        # Who set it, as far as the package says.
        $fromIntune = $null
        if ($winnerInfo) { $fromIntune = [bool]$winnerInfo.Intune }
        if ($null -ne $intuneSource) { $fromIntune = $true }
        if ($null -eq $fromIntune) {
            foreach ($entry in $record.Events) {
                $flag = $(if ($entry.Enrollment) { & $isIntune $entry.Enrollment })
                if ($null -eq $flag -and $null -ne $entry.EnrollmentType) { foreach ($type in $Catalog.enrollmentTypes) { if ([int]$type.type -eq $entry.EnrollmentType) { $flag = [bool]$type.intune } } }
                if ($flag) { $fromIntune = $true; break }
                if ($false -eq $flag) { $fromIntune = $false }
            }
        }
        if ($null -eq $fromIntune -and $record.Sources.Count) {
            $fromIntune = $false
            foreach ($entry in $record.Sources) { if (& $isIntune $entry.EnrollmentId) { $fromIntune = $true } }
        }
        if ($null -eq $fromIntune -and $record.Origin -eq 'NodeCache') { $fromIntune = $true }

        # Result: the first rule that matches (SettingsView.md, Result).
        $dirty = $null -ne $record.Dirty
        if ($dirty -and $record.Dirty.Trim() -ne '1') { $record.Flags.Add("_Dirty has the value '$(Format-ITFoundValue $record.Dirty)', not 1."); & $addNote "A _Dirty companion has a value other than 1." }
        $inStore = $record.InCurrent -or $record.Sources.Count -gt 0
        $valuedStore = $record.HasCurrentValue -or $valuedSources -gt 0
        $result = $null
        $resultText = $null
        $visibility = 'Default'
        $rule = $null
        if ($dirty -and $winner) { $result = 'Failed'; $resultText = 'Stored but not enforced'; $rule = 1 }
        elseif ($dirty) { $result = 'Unrecognised'; $resultText = 'Marked dirty with no configuration source (perhaps a pending removal; unverified)'; $rule = 2 }
        elseif ($winner -and $null -ne $latestFailure -and ($null -eq $latestSet -or $latestFailure.Order -gt $latestSet.Order)) { $result = 'Failed'; $resultText = 'The latest attempt failed'; $rule = 3 }
        elseif ($winner) {
            $winnerName = & $sourceName $winner
            if ($winnerInfo -and $winnerInfo.Intune) {
                $differing = @($others | Where-Object { -not $_.SameAsWinner })
                $result = 'Applied'
                $resultText = 'Applied'
                $rule = 4
                if ($differing.Count) {
                    $resultText = "Applied; overrides $((@($differing | ForEach-Object { $_.Source } | Sort-Object -Unique)) -join ', ')"
                    $rule = 5
                }
            }
            elseif ($null -ne $intuneSource) {
                if ($null -ne $winnerEntry -and $winnerEntry.Value -eq $intuneSource.Value) { $result = 'Applied'; $resultText = "Applied (also set by $winnerName)"; $rule = 7 }
                else { $result = 'Overridden'; $resultText = "Overridden by $winnerName"; $rule = 6 }
            }
            else { $result = 'Applied'; $resultText = "Set by $winnerName"; $visibility = 'AllSources'; $rule = 13 }
        }
        elseif (-not $inStore) {
            $lastRelevant = & $latest @(@($latestFailure, $latestSet, $latestDelete) | Where-Object { $null -ne $_ })
            if ($null -ne $lastRelevant -and $lastRelevant.Kind -ne 'Set' -and $lastRelevant.Kind -ne 'Delete') {
                $since = $(if ($null -ne $latestSet) { $latestSet.Order } else { 0 })
                $licence = @($failures | Where-Object { $_.Kind -eq 'LicenceRejected' -and $_.Order -gt $since }).Count -gt 0
                $result = 'Not applied'
                if ($licence) { $resultText = 'Not applied: not allowed for this edition or licence'; $rule = 8 }
                else { $resultText = "Not applied: rejected$(if ($latestFailure.HResult) { " ($($latestFailure.HResult))" })"; $rule = 9 }
            }
            elseif ($null -ne $lastRelevant -and $lastRelevant.Kind -eq 'Delete') { $result = 'Removed'; $resultText = "Removed (event $($lastRelevant.Id))"; $visibility = 'Hidden'; $rule = 10 }
            elseif ($null -ne $lastRelevant) { $result = 'Unrecognised'; $resultText = "Set in the Admin log (event $($lastRelevant.Id)) but not in the policy store"; $rule = 0 }
            elseif ($record.HasExpected -and $record.Expected) { $result = 'Unrecognised'; $resultText = 'Expected by Intune (node cache), not in the policy store (unverified)'; $rule = 12 }
            else { $result = 'Unrecognised'; $resultText = 'Not in the policy store'; $rule = 0 }
        }
        elseif ($record.InCurrent -and -not $record.HasCurrentValue -and $null -eq $record.ProviderSet -and $null -eq $record.AdmxInstance -and $record.LastWrite -and $valuedSources -eq 0) { $result = 'Removed'; $resultText = 'Removed (only _LastWrite is left)'; $visibility = 'Hidden'; $rule = 10 }
        elseif ($record.HasCurrentValue -and $null -eq $record.ProviderSet) { $result = 'Unrecognised'; $resultText = 'No source recorded'; $visibility = 'Hidden'; $rule = 11 }
        elseif (-not $valuedStore) { $result = 'Removed'; $resultText = 'Removed (only _LastWrite is left)'; $visibility = 'Hidden'; $rule = 10 }
        else { $result = 'Unrecognised'; $resultText = 'Set by a configuration source but not in the merged result'; $rule = 0 }
        if ($visibility -eq 'Default' -and $false -eq $fromIntune) { $visibility = 'AllSources' }
        $transient = $result -eq 'Applied' -and $failures.Count -gt 0

        # Failures: count, attempts (events within a minute of each other are one attempt), first, last, median gap.
        $attempts = New-Object 'System.Collections.Generic.List[datetime]'
        foreach ($entry in $failures) {
            if ($null -eq $entry.TimeUtc) { continue }
            if ($attempts.Count -eq 0 -or [Math]::Abs(($entry.TimeUtc - $attempts[$attempts.Count - 1]).TotalSeconds) -gt 60) { $attempts.Add($entry.TimeUtc) }
        }
        $median = $null
        if ($attempts.Count -ge 3) {
            $gaps = [double[]]@(for ($i = 1; $i -lt $attempts.Count; $i++) { ($attempts[$i] - $attempts[$i - 1]).TotalMinutes })
            [Array]::Sort($gaps)
            $median = [Math]::Round($gaps[[int][Math]::Floor(($gaps.Length - 1) / 2)], 0)
        }
        $errorCode = $(if ($null -ne $latestFailure) { $latestFailure.HResult })
        $errorInfo = $(if ($errorCode) { Get-ITPropertyValue $hresults $errorCode })

        # Documented causes.
        $causes = New-Object 'System.Collections.Generic.List[object]'
        if ($record.Area -eq $rights.area -and ($result -eq 'Failed' -or $result -eq 'Not applied')) {
            foreach ($item in @($formatted.Items | Where-Object { $_.Kind -eq 'SidWithoutPrefix' })) {
                $causes.Add([pscustomobject]@{ Text = "The entry '$($item.Entry)' has no '$($rights.sidPrefix)', so Windows reads it as an account name, not a SID."; Mark = 'Documented'; Reference = $rights.reference })
            }
            $required = Get-ITPropertyValue $rights.requiredSids $record.Setting
            if ($null -ne $required) {
                $present = @($formatted.Items | Where-Object { $_.Kind -eq 'SID' } | ForEach-Object { $_.Sid.ToUpperInvariant() })
                $missing = @(foreach ($sid in $required) { if ($present -notcontains ([string]$sid).ToUpperInvariant()) { "$sid ($(Get-ITPropertyValue $rights.wellKnownSids ([string]$sid)))" } })
                if ($missing.Count) {
                    $causes.Add([pscustomobject]@{ Text = "$($record.Setting) must include $((@($required | ForEach-Object { "$($rights.sidPrefix)$_" })) -join ' and ') as SIDs; without $($missing -join ' and ') Windows fails it with $($rights.requiredHResult) (The request isn't supported)."; Mark = 'Documented'; Reference = $rights.reference })
                }
            }
        }
        if ($rule -eq 8) { $causes.Add([pscustomobject]@{ Text = $Catalog.licence.text; Mark = 'Observed'; Reference = $Catalog.licence.reference }) }

        # Expected by Intune: compared only when both are plain values.
        $comparison = $null
        if ($record.HasExpected) {
            if ($null -eq $value -or $null -eq $record.Expected) { $comparison = 'Not compared' }
            elseif ($value.Contains('<') -or $value.Contains($separator) -or $record.Expected.Contains('<') -or $record.Expected.Contains($separator)) { $comparison = 'Not compared' }
            elseif ($value -eq $record.Expected) { $comparison = 'Equal' }
            else { $comparison = "Intune expects $(Format-ITFoundValue $record.Expected)" }
        }

        $product = Get-ITSettingProduct -Area $record.Area -Areas $Areas
        $meta = $metadata["$($record.Area)|$($record.Setting)"]
        $app = $(if ($product.AdmxApp) { $apps[$product.AdmxApp] })
        $gpKey = $null
        if ($null -ne $meta) {
            if ($meta['GPBlockingRegKeyPath']) { $gpKey = "$($meta['GPBlockingRegKeyPath'])\$($meta['GPBlockingRegValueName'])" }
            elseif ($meta['grouppolicypath']) { $gpKey = "$($meta['grouppolicypath'])\$($meta['grouppolicyname'])" }
        }
        $cspUri = $null
        if ($record.Scope -eq 'Device') { $cspUri = $Catalog.cspUri.device -f $record.Area, $record.Setting }
        elseif ($record.Scope -eq 'User') { $cspUri = $Catalog.cspUri.user -f $record.Area, $record.Setting }
        $lastSet = $null
        foreach ($entry in $sets) {
            if ($winner -and $entry.Enrollment -and $entry.Enrollment -ne $winner) { continue }
            if ($null -eq $lastSet -or $entry.Order -gt $lastSet.Order) { $lastSet = $entry }
        }
        $lastSetText = $(if ($null -ne $lastSet) { $null } elseif (-not $LogPresent) { 'Not recorded: the package has no Admin log of the MDM provider' } elseif ($logStart) { "Not in the retained log (log starts $logStart)" } else { 'Not in the retained log' })

        $storePath = "PolicyManager/CurrentPolicies[$($record.Scope)$(if ($record.UserSid) { " $($record.UserSid)" })]/$($record.Area)/$($record.Setting)"
        $evidence = New-Object 'System.Collections.Generic.List[object]'
        if ($inStore) {
            $evidence.Add([pscustomobject]@{ PSTypeName = 'IntuneTroubleshooter.Evidence'; SourceFile = $reportName; Record = $null; Timestamp = $null; TimeBasis = $null; EventId = $null; CorrelationId = $null; Excerpt = Format-ITFoundValue "$storePath; $(($record.Flags | Select-Object -First 6) -join '; ')" 300 })
        }
        $picked = New-Object 'System.Collections.Generic.List[object]'
        if ($failures.Count) { $picked.Add($failures[0]); if ($failures.Count -gt 1) { $picked.Add($latestFailure) } }
        if ($null -ne $latestSet) { $picked.Add($latestSet) }
        foreach ($entry in $picked) { $evidence.Add((New-ITEvidence -InputObject $entry.Event -MaxExcerpt 300)) }

        $item = [pscustomobject]@{
            PSTypeName            = 'IntuneTroubleshooter.AppliedSetting'
            Scope                 = $record.Scope
            UserSid               = $record.UserSid
            Area                  = $record.Area
            Setting               = $record.Setting
            CspUri                = $cspUri
            Product               = $product.Product
            AdmxApp               = $product.AdmxApp
            CategoryPath          = $product.CategoryPath
            AdmxSourceFile        = $(if ($null -ne $meta) { $meta['SourceAdmxFile'] })
            AdmxIngested          = $(if ($null -ne $app) { $app.Ingested })
            Value                 = $value
            ValueSource           = $valueSource
            ValueDisplay          = $formatted.Display
            ValueFormat           = $formatted.Format
            ValueItems            = @($formatted.Items)
            ListItems             = $listItems
            DefaultValue          = $(if ($null -ne $meta) { $meta['value'] })
            WinningSource         = $(if ($winner) { & $sourceName $winner })
            WinningSourceId       = $winner
            WinningSourceType     = $(if ($null -ne $winnerInfo) { $winnerInfo.Type })
            FromIntune            = $fromIntune
            OtherSources          = $others
            IntuneExpected        = $record.Expected
            ExpectedComparison    = $comparison
            GroupPolicyKey        = $gpKey
            MergeAlgorithm        = $(if ($null -ne $meta) { $(if ($meta['mergealgorithm']) { $meta['mergealgorithm'] } else { $meta['MergeAlgorithm'] }) })
            PolicyType            = $(if ($null -ne $meta) { $(if ($meta['policytype']) { $meta['policytype'] } else { $meta['PolicyType'] }) })
            AllowedValues         = $(if ($null -ne $meta) { $meta['allowedValues'] })
            Range                 = $(if ($null -ne $meta -and $meta['lowrange']) { "$($meta['lowrange'])-$($meta['highrange'])" })
            Result                = $result
            ResultText            = $resultText
            Rule                  = $rule
            Visibility            = $visibility
            ErrorCode             = $errorCode
            ErrorText             = $(if ($null -ne $errorInfo) { "$($errorInfo.name): $($errorInfo.text)" })
            FailureCount          = $failures.Count
            AttemptCount          = $attempts.Count
            FirstFailureUtc       = $(if ($failures.Count) { $failures[0].TimeUtc })
            LastFailureUtc        = $(if ($null -ne $latestFailure) { $latestFailure.TimeUtc })
            MedianIntervalMinutes = $median
            TransientFailures     = $transient
            LastSetUtc            = $(if ($null -ne $lastSet) { $lastSet.TimeUtc })
            LastSetText           = $lastSetText
            LatestEvent           = $(if ($null -ne $latestEvent) { [pscustomobject]@{ Kind = $(if ($failureKinds[$latestEvent.Kind]) { 'Failure' } else { [string]$latestEvent.Kind }); EventId = $latestEvent.Id; TimeUtc = $latestEvent.TimeUtc; Record = $latestEvent.Record } } else { $null })
            Causes                = $causes.ToArray()
            Events                = @(foreach ($entry in $record.Events) { [pscustomobject]@{ EventId = $entry.Id; Kind = $entry.Kind; TimeUtc = $entry.TimeUtc; Record = $entry.Record; HResult = $entry.HResult; Value = $(if ($null -ne $entry.Value) { Format-ITFoundValue $entry.Value 300 }) } })
            Evidence              = $evidence.ToArray()
            Flags                 = $record.Flags.ToArray()
        }

        if ($visibility -eq 'Default' -and ($result -eq 'Failed' -or $result -eq 'Not applied')) {
            $licenceFinding = $rule -eq 8
            $summary = "$resultText."
            if ($failures.Count) {
                $summary += " $($failures.Count) failure event(s) in $($attempts.Count) attempt(s)"
                if ($null -ne $median) { $summary += ", about every $median minutes" }
                if ($attempts.Count) { $summary += ", from $($attempts[0].ToString('yyyy-MM-dd HH:mm', [cultureinfo]::InvariantCulture)) to $($attempts[$attempts.Count - 1].ToString('yyyy-MM-dd HH:mm', [cultureinfo]::InvariantCulture)) UTC" }
                $summary += '.'
            }
            if ($errorCode) { $summary += " Error $errorCode$(if ($null -ne $errorInfo) { " ($($errorInfo.text))" })." }
            # The list is indexed directly: @($causes)[0] on a generic List throws "Argument types do not match" (seen on
            # 5.1.26100 and 7.6.11).
            $causeText = $null
            $causeMark = $null
            $causeReferences = @()
            if ($causes.Count) {
                $causeText = ($causes | ForEach-Object { $_.Text }) -join ' '
                $causeMark = $causes[0].Mark
                $causeReferences = @($causes | ForEach-Object { $_.Reference })
            }
            $severity = [string]$Catalog.failureFinding.severity
            if ($licenceFinding) { $severity = [string]$Catalog.failureFinding.licenceSeverity }
            # The meaning of _Dirty is Unverified: without a failure event a dirty flag alone is only Possible.
            $confidence = 'Possible'
            if ($failures.Count) { $confidence = 'Confirmed' }
            # Rule 8 is a refused edition or licence, rule 1 a setting marked dirty: stored, but not in effect.
            $words = $(if ($licenceFinding) { 'licenceProblem' } elseif ($rule -eq 1) { 'storedProblem' } else { 'problem' })
            $finding = [pscustomobject]@{
                PSTypeName = 'IntuneTroubleshooter.FactFinding'
                Id         = "Setting.$($result -replace ' ', '').$($record.Area).$($record.Setting)"
                Category   = 'Configuration'
                Title      = "$($record.Area)/$($record.Setting) ($($record.Scope)): $resultText"
                Severity   = $severity
                Confidence = $confidence
                Summary    = $summary
                Cause      = $causeText
                Mark       = $causeMark
                Evidence   = $evidence.ToArray()
                References = $causeReferences
                Setting    = $item
                Problem    = New-ITFindingProblem ([string](Get-ITPropertyValue $Catalog.failureFinding $words)) ([string](Get-ITPropertyValue $Catalog.failureFinding "$($words)s"))
                ErrorCode  = New-ITFindingCode -Code $errorCode -Name $(if ($null -ne $errorInfo) { [string]$errorInfo.name }) -Meaning $(if ($null -ne $errorInfo) { [string]$errorInfo.text })
            }
            $findings.Add($finding)
        }
        $item
    }

    # Sorted so both editions list records in the same order: product, area, setting, scope (ordinal).
    $all = @($settings)
    $sortKeys = [string[]]@(foreach ($item in $all) { "$($item.Product)|$($item.Area)|$($item.Setting)|$($item.Scope)|$($item.UserSid)" })
    $array = [object[]]$all
    [Array]::Sort([Array]$sortKeys, [Array]$array, [System.Collections.IComparer][System.StringComparer]::Ordinal)
    # Findings in the same order (records come from a hashtable, whose order differs between editions).
    $findingArray = $findings.ToArray()
    $findingKeys = [string[]]@(foreach ($finding in $findingArray) { $item = $finding.Setting; "$($item.Product)|$($item.Area)|$($item.Setting)|$($item.Scope)|$($item.UserSid)" })
    [Array]::Sort([Array]$findingKeys, [Array]$findingArray, [System.Collections.IComparer][System.StringComparer]::Ordinal)

    $shown =@($array | Where-Object { $_.Visibility -eq 'Default' })
    $count = { param($Items, [string] $Result) @($Items | Where-Object { $_.Result -eq $Result }).Count }
    $groups = @(foreach ($group in @($shown | Group-Object -Property Product)) {
            [pscustomobject]@{ Product = $group.Name; Count = $group.Count; Failed = (& $count $group.Group 'Failed'); NotApplied = (& $count $group.Group 'Not applied'); Overridden = (& $count $group.Group 'Overridden'); Unrecognised = (& $count $group.Group 'Unrecognised') }
        })
    $groupKeys = [string[]]@(foreach ($group in $groups) { '{0}|{1}' -f $(if ($group.Failed + $group.NotApplied -gt 0) { 0 } else { 1 }), $group.Product })
    $groupArray = [object[]]$groups
    [Array]::Sort([Array]$groupKeys, [Array]$groupArray, [System.Collections.IComparer][System.StringComparer]::Ordinal)

    # As of: the last successful sync of the Intune account.
    $asOf = $null
    if ($null -ne $root) {
        foreach ($account in @($root.SelectNodes('DeviceManagementAccount/Enrollment'))) {
            $provider = $account.SelectSingleNode('.//ProviderID')
            if ($null -eq $provider -or $provider.InnerText.Trim() -ne 'MS DM Server') { continue }
            $node = $account.SelectSingleNode('.//ServerLastSuccessTime')
            if ($null -eq $node -or -not $node.InnerText.Trim()) { continue }
            $parsed = [datetime]::MinValue
            $styles = [System.Globalization.DateTimeStyles]'AssumeUniversal, AdjustToUniversal'
            if ([datetime]::TryParseExact($node.InnerText.Trim(), "yyyyMMdd'T'HHmmss'Z'", [cultureinfo]::InvariantCulture, $styles, [ref] $parsed)) { $asOf = [datetime]::SpecifyKind($parsed, [DateTimeKind]::Utc) }
            else { & $addNote "ServerLastSuccessTime '$(Format-ITFoundValue $node.InnerText)' is not in the form yyyyMMddTHHmmssZ." }
            break
        }
    }

    $summary = [pscustomobject]@{
        FromIntune       = $shown.Count
        Applied          = & $count $shown 'Applied'
        Failed           = & $count $shown 'Failed'
        NotApplied       = & $count $shown 'Not applied'
        Overridden       = & $count $shown 'Overridden'
        Unrecognised     = & $count $shown 'Unrecognised'
        Device           = @($shown | Where-Object { $_.Scope -eq 'Device' }).Count
        User             = @($shown | Where-Object { $_.Scope -eq 'User' }).Count
        UserScopes       = @($array | Where-Object { $_.UserSid } | ForEach-Object { $_.UserSid } | Sort-Object -Unique).Count
        Configured       = @($array | Where-Object { $_.WinningSourceId }).Count
        OtherSourcesOnly = @($array | Where-Object { $_.Visibility -eq 'AllSources' }).Count
        Removed          = & $count @($array | Where-Object { $_.Visibility -eq 'Hidden' }) 'Removed'
        NoSourceRecorded = @($array | Where-Object { $_.Rule -eq 11 }).Count
        MultiSource      = $multiSource
        KnownPolicies    = $knownPolicies
        IngestedAdmx     = $ingestedPolicies
        AdmxApps         = $apps.Count
        ExcludedKnobs    = $excludedCount + $excludedEvents
        NoiseEvents      = $noiseCounts
        CacheOnlyEmpty   = $cacheOnlyEmpty
        LogFirstUtc      = $LogFirstUtc
        LogLastUtc       = $LogLastUtc
        Total            = $array.Length
    }
    $other = @(foreach ($failure in $otherFailures.Values) {
            $info = $(if ($failure.HResult) { Get-ITPropertyValue $hresults $failure.HResult })
            [pscustomobject]@{ Uri = $failure.Uri; Csp = $failure.Csp; HResult = $failure.HResult; ErrorText = $(if ($null -ne $info) { "$($info.name): $($info.text)" }); Count = $failure.Count; EventIds = $failure.EventIds.ToArray(); FirstUtc = $failure.First; LastUtc = $failure.Last; Evidence = @(New-ITEvidence -InputObject $failure.LastEvent -MaxExcerpt 300) }
        })
    $otherKeys = [string[]]@(foreach ($failure in $other) { "$($failure.Uri)|$($failure.HResult)" })
    $otherArray = [object[]]$other
    [Array]::Sort([Array]$otherKeys, [Array]$otherArray, [System.Collections.IComparer][System.StringComparer]::Ordinal)
    $rightsList = @(foreach ($group in $rightsEvents.Values) {
            [pscustomobject]@{ Right = $group.Right; Account = $group.Account; Sid = $group.Sid; HResult = $group.HResult; Count = $group.Count; FirstUtc = $group.First; LastUtc = $group.Last; Evidence = @(New-ITEvidence -InputObject $group.LastEvent -MaxExcerpt 300) }
        })
    $rightsKeys = [string[]]@(foreach ($group in $rightsList) { "$($group.Right)|$($group.Sid)|$($group.Account)|$($group.HResult)" })
    $rightsArray = [object[]]$rightsList
    [Array]::Sort([Array]$rightsKeys, [Array]$rightsArray, [System.Collections.IComparer][System.StringComparer]::Ordinal)
    $evidenceState = $(if ($null -ne $policyManager) { 'Read' } else { 'NoEvidence' })
    $reason = $(if ($null -eq $root) { 'MDMDiagReport.xml was not read.' } elseif ($null -eq $policyManager) { 'MDMDiagReport.xml has no PolicyManager element.' })
    $noteList = @(foreach ($note in $notes) { if ($noteCounts[$note] -gt 1) { "$note ($($noteCounts[$note]) times)" } else { $note } })
    # Ordinal order: notes are added while hashtables are walked, whose order differs between editions.
    $noteList = [string[]]$noteList
    [Array]::Sort($noteList, [System.StringComparer]::Ordinal)
    [pscustomobject]@{
        PSTypeName       = 'IntuneTroubleshooter.AppliedSettings'
        Evidence         = $evidenceState
        Reason           = $reason
        Source           = $reportName
        AsOf             = $asOf
        Settings         = $array
        Groups           = $groupArray
        Summary          = $summary
        OtherFailures    = $otherArray
        UserRightsEvents = $rightsArray
        Findings         = $findingArray
        Unrecognised     = [string[]]$noteList
    }
}
