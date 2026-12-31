function Get-ITUpdateSource {
    <#
    .SYNOPSIS
        Where Windows takes each type of update from, Windows Update or a WSUS server, and what the policies ask for.
    .DESCRIPTION
        From the part policy of windows-update.json (Get-ITLocalWindowsUpdate), which a package collected on the device from
        30 December 2026 holds. The values, the words and the findings are data: Data/Facts/Updates.json.

        PolicyState is what Windows decided from Group Policy, Configuration Manager and Intune together, and is preferred to
        what was merely configured. For each type:
        - no WSUS server in use: Windows Update, whatever a value says (Microsoft: without a server the policy has no effect);
        - the decided value: 0 is Windows Update, 1 is WSUS. For feature and quality updates Windows also gives its own verdict
          (IsWUfBDualScanActive). When the two disagree, the source is CannotTell;
        - no decided value: that verdict for feature and quality updates. Drivers and other updates stay on WSUS, except that
          it is CannotTell when Intune manages updates;
        - no PolicyState on the device: the value Group Policy configured, when the switch in the subkey AU is on, else CannotTell.
    .PARAMETER Settings
        The applied settings (Get-ITAppliedSetting), for what Intune asks. Without them no finding is made.
    .OUTPUTS
        Evidence (Read, Partial or NoEvidence), Reason, Decided (PolicyState was there), Categories (Id, Label, Source, From:
        NoServer, Decided, DualScan, Server or Configured, and Intune: the settings of Intune for it), Server (Used, Set,
        FromIntune), DualScan, Switch (On, WrongPlace), Partial, DisableDualScan (Windows 10 only), Target (GroupPolicy,
        Intune, Differs), Wanted (Intune itself asks for WSUS) and References.
    #>
    [CmdletBinding()]
    param([AllowNull()] $Document, [AllowNull()] $Settings, [AllowNull()][string] $Build, [Parameter(Mandatory)][AllowEmptyCollection()] $Problems)
    $catalog = Get-ITFactCatalog -Name Updates
    $result = [pscustomobject]@{
        PSTypeName = 'IntuneTroubleshooter.UpdateSource'
        Evidence = 'NoEvidence'; Reason = [string]$catalog.missing; Decided = $false; Categories = [object[]]@(); Server = $null; DualScan = $null; Switch = $null
        Partial = $false; DisableDualScan = $null; Target = $null; Wanted = $false; References = $catalog.references
    }
    $policy = Get-ITPropertyValue $Document 'policy'
    if ($policy -isnot [System.Management.Automation.PSCustomObject]) { return $result }
    $notRead = New-Object 'System.Collections.Generic.List[string]'
    $parts = @{}
    foreach ($entry in @(@('state', 'what Windows decided (PolicyState)'), @('configured', 'the Windows Update policies'), @('automatic', 'the automatic update policies'))) {
        $part = Get-ITPropertyValue $policy $entry[0]
        $values = @{}
        $message = Get-ITRecordValue $part 'error'
        if ($part -isnot [System.Management.Automation.PSCustomObject]) { $message = 'The record has nothing about this key.' }
        if ($null -ne $message) {
            $notRead.Add($entry[1])
            Add-ITFactProblem -List $Problems -Area 'Updates' -Source 'windows-update.json' -Message "On the device, $($entry[1]) could not be read: $(Format-ITFoundValue $message 300)"
        }
        else { foreach ($value in @(Get-ITRecordList (Get-ITPropertyValue $part 'values'))) { if ([string](Get-ITPropertyValue $value 'key') -eq '') { $values[[string](Get-ITPropertyValue $value 'name')] = Get-ITRecordValue $value 'data' } } }
        $parts[$entry[0]] = [pscustomobject]@{ Read = $null -eq $message; Values = $values }
    }
    $number = {
        param([string] $Part, [string] $Name)
        $value = $parts[$Part].Values[$Name]
        if ($null -eq $value) { return }
        if ($value -is [int] -or $value -is [long]) { return [long]$value }
        Add-ITFactProblem -List $Problems -Area 'Updates' -Source 'windows-update.json' -Kind Unrecognised -Message "$Name '$(Format-ITFoundValue $value)' is not a number."
    }

    $intune = @{}
    foreach ($record in @(Get-ITPropertyList $Settings 'Settings')) { if ($null -ne $record -and $record.Area -eq $catalog.area -and $record.FromIntune -and $null -ne $record.Value -and [string]$record.Value -ne '') { $intune[[string]$record.Setting] = [string]$record.Value } }
    $fromIntune = $intune.ContainsKey([string]$catalog.serverSetting)
    $set = [bool]$parts['configured'].Values['WUServer']
    $asked = & $number 'automatic' 'UseWUServer'
    # Not known when a key could not be read and the other does not settle it.
    $used = $(if ($fromIntune -or ($set -and $asked -eq 1)) { $true } elseif (($parts['configured'].Read -and -not $set) -or ($parts['automatic'].Read -and $asked -ne 1)) { $false })
    $result.Server = [pscustomobject]@{ Used = $used; Set = $set; FromIntune = $fromIntune }
    $result.Decided = $parts['state'].Read -and $parts['state'].Values.Count -gt 0
    $verdict = & $number 'state' 'IsWUfBDualScanActive'
    $result.DualScan = $(if ($null -ne $verdict) { $verdict -ne 0 })
    $inPlace = & $number 'automatic' 'UseUpdateClassPolicySource'
    $wrongPlace = & $number 'configured' 'UseUpdateClassPolicySource'
    $decidedSwitch = & $number 'state' 'UseUpdateClassPolicySource'
    $on = $(if ($null -ne $decidedSwitch) { $decidedSwitch -eq 1 } else { $inPlace -eq 1 })
    $result.Switch = [pscustomobject]@{ On = $on; WrongPlace = $null -ne $wrongPlace }
    $major = 0
    if ([int]::TryParse(($Build -split '\.')[0], [ref]$major) -and $major -lt [int]$catalog.windows11Build) { $off = & $number 'configured' 'DisableDualScan'; $result.DisableDualScan = $(if ($null -ne $off) { $off -eq 1 }) }

    $manages = @($catalog.categories | ForEach-Object { $_.intune } | Where-Object { $intune.ContainsKey([string]$_) }).Count -gt 0
    $count = 0
    $result.Categories = [object[]]@(foreach ($category in $catalog.categories) {
            $decided = & $number 'state' ([string]$category.value)
            $configured = & $number 'configured' ([string]$category.value)
            if ($null -ne $(if ($result.Decided) { $decided } else { $configured })) { $count++ }
            $source = 'CannotTell'
            $from = $null
            if ($used -eq $false) { $source = 'WindowsUpdate'; $from = 'NoServer' }
            elseif ($null -eq $used) { $from = $null }
            elseif ($result.Decided) {
                if ($decided -eq 0 -or $decided -eq 1) {
                    if (-not $category.dualScan -or $null -eq $result.DualScan -or $result.DualScan -eq ($decided -eq 0)) { $source = $(if ($decided -eq 0) { 'WindowsUpdate' } else { 'Wsus' }); $from = 'Decided' }
                }
                elseif ($category.dualScan) { if ($null -ne $result.DualScan) { $source = $(if ($result.DualScan) { 'WindowsUpdate' } else { 'Wsus' }); $from = 'DualScan' } }
                elseif (-not $manages) { $source = 'Wsus'; $from = 'Server' }
            }
            elseif ($on -and ($configured -eq 0 -or $configured -eq 1)) { $source = $(if ($configured -eq 0) { 'WindowsUpdate' } else { 'Wsus' }); $from = 'Configured' }
            [pscustomobject]@{ Id = [string]$category.id; Label = [string]$category.label; Source = $source; SourceLabel = [string]$catalog.sources.$source; From = $from; Intune = [string[]]@($category.intune | Where-Object { $intune.ContainsKey([string]$_) }) }
        })
    $result.Partial = $on -and $used -eq $true -and $count -gt 0 -and $count -lt @($catalog.categories).Count
    $result.Wanted = $fromIntune -or @($catalog.categories | Where-Object { $_.dualScan -and $intune[[string]$_.value] -eq '1' }).Count -gt 0

    $version = $(if ((& $number 'configured' 'TargetReleaseVersion') -eq 1) { [string]$parts['configured'].Values['TargetReleaseVersionInfo'] })
    $product = [string]$parts['configured'].Values['ProductVersion']
    $wanted = [string]$intune['TargetReleaseVersion']
    $wantedProduct = [string]$intune['ProductVersion']
    if ($version -or $wanted) {
        $differs = [bool]($version -and $wanted -and ($version.Trim() -ne $wanted.Trim() -or ($product -and $wantedProduct -and ($product -replace '^\s*Windows\s+').Trim() -ne ($wantedProduct -replace '^\s*Windows\s+').Trim())))
        $result.Target = [pscustomobject]@{
            GroupPolicy = $(if ($version) { Format-ITFoundValue "$(if ($product) { "$product " })$version" 80 }); Intune = $(if ($wanted) { Format-ITFoundValue "$(if ($wantedProduct) { "$wantedProduct " })$wanted" 80 }); Differs = $differs
        }
    }
    $result.Evidence = $(if ($notRead.Count) { 'Partial' } else { 'Read' })
    $result.Reason = $(if ($notRead.Count) { "Not read on the device: $($notRead -join ', ')." })
    $result
}

function ConvertTo-ITUpdateSourceFinding {
    <#
    .SYNOPSIS
        The fact findings about where updates come from.
    .DESCRIPTION
        Category UpdateSource, InstanceKey 'updates|partial', 'updates|wsus' or 'updates|target':
        - partial: a source is set for only some of the four types, and Intune manages feature or quality updates;
        - wsus: a type Intune has a policy for comes from WSUS. Not beside partial, which explains it, and not when Intune
          itself asks for WSUS. Confirmed when Windows decided it, Possible when it is only configured;
        - target: Group Policy and Intune name different Windows versions.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Source, [AllowNull()] $ReadUtc, [AllowNull()] $OfferedCount)
    if ($Source.Evidence -eq 'NoEvidence') { return }
    $catalog = Get-ITFactCatalog -Name Updates
    $make = {
        param([string] $Name, [string] $Title, [string] $Confidence, [string] $Summary, [string] $Excerpt)
        $rule = $catalog.findings.$Name
        $cause = [string](Get-ITPropertyValue $rule 'cause')
        [pscustomobject]@{
            PSTypeName      = 'IntuneTroubleshooter.FactFinding'
            Id              = [string]$rule.id
            Category        = 'UpdateSource'
            Title           = $Title
            Severity        = [string]$rule.severity
            Confidence      = $Confidence
            Summary         = $Summary
            Cause           = $(if ($cause) { $cause })
            CauseConfidence = $(if ($cause) { 'High confidence' })
            Mark            = 'Documented'
            Recommendations = [string[]]@($rule.recommendations)
            References      = @(foreach ($reference in $rule.references) { $found = Get-ITPropertyValue $catalog.references $reference; if ($null -ne $found) { [pscustomobject]@{ title = [string]$found.title; url = [string]$found.url } } })
            Evidence        = @([pscustomobject]@{ PSTypeName = 'IntuneTroubleshooter.Evidence'; SourceFile = "$($script:ITLocalRecordFolder)/windows-update.json"; Record = $null; Timestamp = $(if ($ReadUtc -is [datetime]) { $ReadUtc }); TimeBasis = $(if ($ReadUtc -is [datetime]) { 'Utc' }); EventId = $null; CorrelationId = $null; Excerpt = $Excerpt })
            Setting         = $null
            InstanceKey     = "updates|$Name"
            Subject         = 'Where updates come from'
            Problem         = New-ITFindingProblem ([string]$rule.title) ([string]$rule.many)
            ErrorCode       = $null
        }
    }
    $managed = @($Source.Categories | Where-Object { $_.Intune.Count })
    $wsus = @($managed | Where-Object { $_.Source -eq 'Wsus' })
    $listed = (@($Source.Categories | ForEach-Object { "$($_.Label): $($_.SourceLabel)" }) -join '; ') + '.'
    $none = $(if ($null -ne $OfferedCount -and $OfferedCount -eq 0) { ' At its last scan Windows was offered no update. If updates are missing on this device, this is the likely reason.' } else { '' })
    $names = @($wsus | ForEach-Object { $_.Label.ToLowerInvariant() }) -join ' and '
    if ($managed.Count -and $Source.Partial -and -not $Source.Wanted) {
        $summary = "Intune manages updates on this device. Group Policy or Configuration Manager sets where updates come from, but only for some of the four update types.$(if ($wsus.Count) { " Windows now takes $names from WSUS." })$none"
        & $make 'partial' 'Where updates come from is set for only some update types' 'Confirmed' $summary "Source per type set only in part, and the switch UseUpdateClassPolicySource is on. $listed"
    }
    elseif ($wsus.Count -and -not $Source.Wanted) {
        $settings = @($wsus | ForEach-Object { $_.Intune } | Select-Object -Unique) -join ', '
        $title = "$($names.Substring(0, 1).ToUpperInvariant())$($names.Substring(1)) come from WSUS, although Intune manages them"
        $summary = "Windows $(if ($Source.Decided) { 'takes' } else { 'is set to take' }) $names from a WSUS server. Intune manages them with $settings, and those settings do not apply to updates from WSUS.$none"
        & $make 'wsus' $title $(if ($Source.Decided) { 'Confirmed' } else { 'Possible' }) $summary "$listed WSUS server set: $(if ($Source.Server.Set) { 'yes' } else { 'no' })."
    }
    if ($null -ne $Source.Target -and $Source.Target.Differs) {
        & $make 'target' 'Group Policy and Intune ask for different Windows versions' 'Confirmed' "Group Policy asks for $($Source.Target.GroupPolicy), and Intune for $($Source.Target.Intune). Only one of the two can take effect." "Target version of Group Policy: $($Source.Target.GroupPolicy). Of Intune: $($Source.Target.Intune)."
    }
}
