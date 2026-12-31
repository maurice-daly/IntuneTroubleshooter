function Get-ITIdentityEvent {
    <#
    .SYNOPSIS
        What the Admin log of the MDM provider says about automatic enrollment (events 75 and 76) and about a remote wipe
        that Windows could not run (event 400).
    .DESCRIPTION
        The event IDs, the log and the address of the wipe are data: Data/Facts/Identity.json, 'events'.

        The latest of 75 and 76 decides, in the order they were written: Succeeded or Failed. Neither is None, never
        "succeeded": the log rolls over. Windows can log 76 again on a device that is enrolled already, so what it means is
        decided with the device's enrollment (Get-ITIdentityEventFinding).

        Microsoft shows the text of event 76 and not its data fields, and no package with one was available. The code is
        therefore found by its form in any field (Get-ITIdentityEventCode), and empty when there is none.
    .OUTPUTS
        IntuneTroubleshooter.IdentityEvents: Evidence (Read, Partial or NoEvidence), Reason, AutoEnrollment (State,
        LastSuccessUtc, FirstFailureUtc, LastFailureUtc, Failures, Code, Evidence) and Wipe (Failures, FirstUtc, LastUtc,
        Code, Evidence; empty without one). The failures are those since the last success.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Session, [Parameter(Mandatory)] $Catalog, [Parameter(Mandatory)][AllowEmptyCollection()] $Problems)
    $rule = $Catalog.events
    $result = [ordered]@{ PSTypeName = 'IntuneTroubleshooter.IdentityEvents'; Evidence = 'NoEvidence'; Reason = "The $($rule.label) is not in the package."; AutoEnrollment = $null; Wipe = $null }
    $records = @()
    try {
        $records = @(Get-ITSourceData -Session $Session -Name $rule.source -EventId ([int[]]@($rule.enrolled, $rule.enrollFailed, $rule.actionFailed)))
        $status = @(Get-ITSourceStatus -Session $Session -Name $rule.source)[0]
        # A log that could not be read is reported once, by the area that reads most of it (the settings).
        $damaged = @(Get-ITPropertyList $status 'Errors').Count -gt 0
        if ([bool](Get-ITPropertyValue $status 'Present')) {
            $result.Evidence = $(if ($damaged) { 'Partial' } else { 'Read' })
            $result.Reason = $(if ($damaged) { "The $($rule.label) could be read only in part, so later events may be missing." })
        }
    }
    catch {
        Add-ITFactProblem -List $Problems -Area 'Identity' -Source $rule.source -Message (Get-ITErrorText $_)
        $result.Reason = "The $($rule.label) could not be read."
        return [pscustomobject]$result
    }

    $success = $null
    $failed = New-Object 'System.Collections.Generic.List[object]'
    $wipes = New-Object 'System.Collections.Generic.List[object]'
    foreach ($record in $records) {
        $data = Get-ITPropertyValue $record 'Data'
        if ($data -isnot [System.Collections.IDictionary]) { continue }
        $id = [string]$data['EventID']
        if ($id -eq [string]$rule.enrolled) { $success = $record; $failed.Clear() }
        elseif ($id -eq [string]$rule.enrollFailed) { $failed.Add($record) }
        elseif ($id -eq [string]$rule.actionFailed) {
            $fields = $data['Fields']
            if ($fields -is [System.Collections.IDictionary] -and [string]$fields[[string]$rule.uriField] -match $rule.wipeUri) { $wipes.Add($record) }
        }
    }
    $result.AutoEnrollment = [pscustomobject]@{
        PSTypeName      = 'IntuneTroubleshooter.AutoEnrollment'
        State           = $(if ($failed.Count) { 'Failed' } elseif ($null -ne $success) { 'Succeeded' } else { 'None' })
        LastSuccessUtc  = Get-ITPropertyValue $success 'TimestampUtc'
        FirstFailureUtc = $(if ($failed.Count) { $failed[0].TimestampUtc })
        LastFailureUtc  = $(if ($failed.Count) { $failed[$failed.Count - 1].TimestampUtc })
        Failures        = $failed.Count
        Code            = $(if ($failed.Count) { Get-ITIdentityEventCode -Fields $failed[$failed.Count - 1].Data['Fields'] })
        Evidence        = [object[]]@(foreach ($record in @($failed | Select-Object -Last 3)) { New-ITEvidence -InputObject $record -MaxExcerpt 300 })
    }
    if ($wipes.Count) {
        $last = $wipes[$wipes.Count - 1]
        $result.Wipe = [pscustomobject]@{
            PSTypeName = 'IntuneTroubleshooter.RemoteWipe'
            Failures   = $wipes.Count
            FirstUtc   = $wipes[0].TimestampUtc
            LastUtc    = $last.TimestampUtc
            Code       = Get-ITIdentityEventCode -Fields $last.Data['Fields'] -Name $rule.codeField
            Evidence   = [object[]]@(foreach ($record in @($wipes | Select-Object -Last 3)) { New-ITEvidence -InputObject $record -MaxExcerpt 300 })
        }
    }
    [pscustomobject]$result
}

function Get-ITIdentityEventCode {
    <#
    .SYNOPSIS
        The error code of an event as '0x' and eight digits, or nothing: from the field named, else the last value of all
        fields that is a failure code and nothing else.
    .DESCRIPTION
        A failure code is an HRESULT with its first bit set, in hexadecimal or as a decimal number. Event 76 can hold a
        second number first, which Microsoft's text calls the device credential (0x0 or 0x1): that is not one.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] $Fields, [AllowNull()][string] $Name)
    if ($Fields -isnot [System.Collections.IDictionary]) { return }
    $values = @(foreach ($value in $Fields.Values) { "$value" }; if ($Name -and $Fields.Contains($Name)) { "$($Fields[$Name])" })
    $code = $null
    foreach ($text in $values) {
        $number = [long]0
        $text = $text.Trim()
        if ($text -match '^0[xX]([0-9A-Fa-f]{8})$') { $number = [Convert]::ToInt64($Matches[1], 16) }
        elseif ($text -notmatch '^-?\d{9,10}$' -or -not [long]::TryParse($text, [Globalization.NumberStyles]::AllowLeadingSign, [Globalization.CultureInfo]::InvariantCulture, [ref] $number)) { continue }
        elseif ($number -lt 0 -and $number -ge [int]::MinValue) { $number += 0x100000000L }
        if ($number -ge 0x80000000L -and $number -le 0xFFFFFFFFL) { $code = '0x{0:x8}' -f $number }
    }
    $code
}

function Get-ITEarlierTenantCause {
    <#
    .SYNOPSIS
        What the sign-in details of another tenant say about a failed automatic enrollment, or nothing: only for the code
        Microsoft documents for it, and only when Windows holds such details (Get-ITEarlierTenant, State Other).
    .OUTPUTS
        Text, Cause, Confidence, Recommendations, Key, Reference (as a finding of a flow holds it) and Evidence.
    #>
    [CmdletBinding()]
    param([AllowNull()] $LocalIdentity, [AllowNull()][string] $Code, [Parameter(Mandatory)] $Knowledge)
    $join = Get-ITPropertyValue $LocalIdentity 'HybridJoin'
    $found = Get-ITPropertyValue $join 'EarlierTenants'
    if ([string](Get-ITPropertyValue $found 'State') -ne 'Other') { return }
    $settings = (Get-ITFactCatalog -Name LocalIdentity).hybridJoin.earlierTenant
    if ($Code -ne [string]$settings.code) { return }
    $others = @(foreach ($item in $found.Items) { if ($item.Relation -eq 'Other') { $item.TenantId } elseif ($null -ne $item.AddressTenant) { $item.AddressTenant } }) | Select-Object -Unique
    $key = [string]$settings.analysisReference
    $reference = Get-ITPropertyValue $Knowledge.References $key
    [pscustomobject]@{
        Text            = "Windows still holds the sign-in details of $(if (@($others).Count -eq 1) { 'another tenant' } else { "$(@($others).Count) other tenants" }) ($(@($others) -join ', ')). This device belongs to $($found.Expected)$(if ($found.ExpectedFrom -eq 'Registry') { ', the tenant set in the registry for the join' } else { ', as dsregcmd /status says' })."
        Cause           = [string]$settings.cause
        Confidence      = [string]$settings.causeConfidence
        Recommendations = [string[]]@($settings.recommendations)
        Key             = $key
        Reference       = $(if ($null -ne $reference) { [pscustomobject]@{ Key = $key; Title = [string](Get-ITPropertyValue $reference 'title'); Url = [string](Get-ITPropertyValue $reference 'url'); Checked = [string](Get-ITPropertyValue $reference 'checked'); ThirdParty = $false } })
        Evidence        = [pscustomobject]@{
            PSTypeName = 'IntuneTroubleshooter.Evidence'; SourceFile = [string](Get-ITPropertyValue $join 'Source'); Record = $null; Timestamp = $(if ($join.CapturedUtc -is [datetime]) { $join.CapturedUtc }); TimeBasis = $(if ($join.CapturedUtc -is [datetime]) { 'Utc' }); EventId = $null; CorrelationId = $null
            Excerpt = "$([string]$settings.path): $(@($found.Items | ForEach-Object { "$($_.TenantId)$(if ($null -ne $_.AddressTenant) { " (its sign-in address names $($_.AddressTenant))" })" }) -join ', ')"
        }
    }
}

function Get-ITIdentityEventFinding {
    <#
    .SYNOPSIS
        The fact findings about automatic enrollment that failed and a remote wipe that Windows could not run.
    .DESCRIPTION
        Made after the flows, as Get-ITStateHistoryFinding is, because the enrollment flow can show the same failure.

        Automatic enrollment: only when the device has no enrollment in Intune (None, from an export of the Enrollments
        key that was read), the latest result is a failure, and the device did not enroll after it (-EnrolledUtc, event 72
        of the Enrollment log). There is one finding for one problem:
        - the enrollment flow already has a failed enrollment with the same code, or at most five minutes from it: none;
        - there is a finding that the device is joined and not enrolled, or has a wrong MDM address: it takes the time, the
          code, what to do about the code, and the events (it is changed in place);
        - otherwise a finding of its own. This is how it is told for a hybrid joined device.

        In each of the three cases, when the code is the one Microsoft documents for a device that was joined to another
        tenant (0x8018002b) and Windows holds the sign-in details of another tenant (Get-ITEarlierTenant, State Other), the
        finding says so and gives the steps of that page. A finding of the enrollment flow is changed in place for this.

        A remote wipe: a finding whatever the enrollment, because the package itself shows that the device was not wiped.
        The cause (Windows RE is off) is given only for the code Microsoft gives it for.
    .PARAMETER FactFindings
        Facts.Findings.
    .PARAMETER Findings
        The findings of the flows.
    .PARAMETER LocalIdentity
        The LocalIdentity facts, for the tenants whose sign-in details Windows holds.
    .OUTPUTS
        Fact findings, as Facts.Findings holds them: category Identity with InstanceKey 'enrollment|auto', and category
        DeviceActions with 'action|wipe'.
    #>
    [CmdletBinding()]
    param(
        [AllowNull()] $Identity,
        [AllowEmptyCollection()][object[]] $FactFindings = @(),
        [AllowEmptyCollection()][object[]] $Findings = @(),
        [AllowNull()] $EnrolledUtc,
        [AllowNull()] $LocalIdentity,
        [Parameter(Mandatory)] $Knowledge
    )
    $events = Get-ITPropertyValue $Identity 'Events'
    if ($null -eq $events) { return }
    $catalog = Get-ITFactCatalog -Name Identity
    $culture = [Globalization.CultureInfo]::InvariantCulture
    $at = { param($Time) if ($Time -is [datetime]) { " at $($Time.ToString('yyyy-MM-dd HH:mm', $culture)) UTC" } }
    $cite = { param($Names) foreach ($name in $Names) { $reference = Get-ITPropertyValue $catalog.references $name; if ($null -ne $reference) { [pscustomobject]@{ title = [string]$reference.title; url = [string]$reference.url } } } }
    $make = {
        param($Rule, [string] $Title, [string] $Summary, [string] $Cause, [string[]] $Recommendations, [object[]] $References, [object[]] $Evidence, [string] $Key, [string] $Subject, $ErrorCode)
        [pscustomobject]@{
            PSTypeName      = 'IntuneTroubleshooter.FactFinding'
            Id              = [string]$Rule.id
            Category        = $(if ($Key -eq 'action|wipe') { 'DeviceActions' } else { 'Identity' })
            Title           = $Title
            Severity        = [string]$Rule.severity
            Confidence      = [string]$Rule.confidence
            Summary         = $Summary
            Cause           = $(if ($Cause) { $Cause })
            CauseConfidence = $(if ($Cause) { [string]$Rule.causeConfidence })
            Mark            = $(if ($Cause) { 'Documented' })
            Recommendations = [string[]]@($Recommendations | Where-Object { $_ })
            References      = $References
            Evidence        = $Evidence
            Setting         = $null
            InstanceKey     = $Key
            Subject         = $Subject
            Problem         = New-ITFindingProblem ([string]$Rule.title) ([string]$Rule.many)
            ErrorCode       = $ErrorCode
        }
    }

    $auto = Get-ITPropertyValue $events 'AutoEnrollment'
    $state = [string](Get-ITPropertyValue (Get-ITPropertyValue $Identity 'Enrollment') 'State')
    $last = Get-ITPropertyValue $auto 'LastFailureUtc'
    $enrolledAfter = $EnrolledUtc -is [datetime] -and $last -is [datetime] -and $EnrolledUtc -ge $last
    if ([string](Get-ITPropertyValue $auto 'State') -eq 'Failed' -and $state -eq 'None' -and -not $enrolledAfter) {
        $info = Get-ITCodeInfo -Code $auto.Code -Knowledge $Knowledge -Flow 'enrollment'
        $tenants = Get-ITEarlierTenantCause -LocalIdentity $LocalIdentity -Code $auto.Code -Knowledge $Knowledge
        $shown = $false
        foreach ($finding in $Findings) {
            if ([string](Get-ITPropertyValue $finding 'Flow') -ne 'enrollment' -or [string](Get-ITPropertyValue $finding 'State') -eq 'recovered') { continue }
            $seen = Get-ITPropertyValue $finding 'LastSeenUtc'
            $hex = [string](Get-ITPropertyValue (Get-ITPropertyValue $finding 'ErrorCode') 'Hex')
            if (($auto.Code -and $hex -eq $auto.Code) -or ($seen -is [datetime] -and $last -is [datetime] -and [Math]::Abs(($seen - $last).TotalMinutes) -le 5)) {
                $shown = $true
                # The page behind the text is about this code only.
                if ($null -ne $tenants -and $hex -eq $auto.Code) {
                    $finding.WhatHappened = "$($finding.WhatHappened) $($tenants.Text)".Trim()
                    $finding.LikelyCauses = @(@([pscustomobject]@{ Text = $tenants.Cause; Confidence = $tenants.Confidence; Basis = 'The code, and the tenants whose sign-in details Windows holds on this device'; Reference = $tenants.Key; FurtherChecks = @() }) + @($finding.LikelyCauses))
                    $finding.Recommendations = [string[]]@(@($tenants.Recommendations) + @($finding.Recommendations))
                    if ($null -ne $tenants.Reference -and @($finding.References | Where-Object { $_.Key -eq $tenants.Key }).Count -eq 0) { $finding.References = @(@($finding.References) + @($tenants.Reference)) }
                    $finding.Evidence = @(@($finding.Evidence) + @($tenants.Evidence))
                }
            }
        }
        if (-not $shown) {
            $codeText = Format-ITCodeText -Code $auto.Code -Knowledge $Knowledge -Flow 'enrollment'
            $times = "$(if ($auto.Failures -gt 1) { "$($auto.Failures) times, the last" } else { 'once,' })$(& $at $last)"
            $action = [string](Get-ITPropertyValue $info 'Action')
            $codeReferences = @(foreach ($name in @(Get-ITPropertyValue $info 'Reference') + @(Get-ITPropertyList $info 'SeeAlso')) {
                    $reference = $(if ($name) { Get-ITPropertyValue $Knowledge.References $name })
                    if ($null -ne $reference) { [pscustomobject]@{ title = [string]$reference.title; url = [string]$reference.url } }
                })
            $target = $null
            foreach ($finding in $FactFindings) { if ([string](Get-ITPropertyValue $finding 'Category') -eq 'Identity' -and [string](Get-ITPropertyValue $finding 'InstanceKey') -in 'enrollment|none', 'enrollment|address') { $target = $finding } }
            if ($null -ne $target) {
                $target.Summary = "$($target.Summary) Windows tried to enroll the device automatically and failed $times$codeText.$(if ($null -ne $tenants) { " $($tenants.Text)" })"
                $target.Recommendations = [string[]]@(@(if ($null -ne $tenants) { $tenants.Recommendations }) + @($target.Recommendations) + @($action) | Where-Object { $_ })
                $target.References = @(@($target.References) + $codeReferences)
                $target.Evidence = @(@($target.Evidence) + @($auto.Evidence) + @(if ($null -ne $tenants) { $tenants.Evidence }))
                $target.ErrorCode = New-ITFindingCode -Info $info
            }
            else {
                $rule = $catalog.findings.autoEnrollment
                $summary = "The device is not enrolled in Intune. Windows tried to enroll it automatically and failed $times$codeText."
                if ((Get-ITPropertyValue (Get-ITPropertyValue $Identity 'Join') 'Entra') -eq $false) { $summary += ' The device is not joined to Microsoft Entra ID, which automatic enrollment needs.' }
                $meaning = [string](Get-ITPropertyValue $info 'Meaning')
                $cause = $(if ($null -ne $tenants) { $tenants.Cause } elseif ($meaning) { "$meaning $($info.Detail)".Trim() })
                if ($null -ne $tenants) { $summary += " $($tenants.Text)" }
                # The meaning of the code names other causes, so with this cause the title has the code only.
                $title = $(if ($null -ne $tenants) { "Automatic enrollment in Intune failed with code $($auto.Code), and Windows holds the sign-in details of another tenant" } else { "Automatic enrollment in Intune failed$codeText" })
                & $make $rule $title $summary $cause (@(if ($null -ne $tenants) { $tenants.Recommendations }) + @($action) + @($rule.recommendations)) (@($codeReferences) + @(& $cite $rule.references)) (@($auto.Evidence) + @(if ($null -ne $tenants) { $tenants.Evidence })) 'enrollment|auto' 'Enrollment in Intune' (New-ITFindingCode -Info $info)
            }
        }
    }

    $wipe = Get-ITPropertyValue $events 'Wipe'
    if ($null -ne $wipe) {
        $rule = $catalog.findings.wipe
        $known = $wipe.Code -eq $rule.recoveryCode
        $codeText = $(if ($known) { " with code $($wipe.Code) ($($rule.recoveryName): $($rule.recoveryMeaning))" } else { Format-ITCodeText -Code $wipe.Code -Knowledge $Knowledge })
        $summary = "Intune asked this device to wipe itself. Windows could not run the wipe: it failed $(if ($wipe.Failures -gt 1) { "$($wipe.Failures) times, the last" } else { 'once,' })$(& $at $wipe.LastUtc)$codeText. The device still has its data."
        $errorCode = $(if ($known) { New-ITFindingCode -Code $wipe.Code -Name $rule.recoveryName -Meaning $rule.recoveryMeaning -Short $rule.recoveryShort } else { New-ITFindingCode -Info (Get-ITCodeInfo -Code $wipe.Code -Knowledge $Knowledge) })
        & $make $rule "The remote wipe of this device failed$codeText" $summary $(if ($known) { [string]$rule.cause }) $(if ($known) { @($rule.recommendations) } else { @($rule.otherRecommendations) }) @(& $cite $rule.references) @($wipe.Evidence) 'action|wipe' 'Remote wipe' $errorCode
    }
}
