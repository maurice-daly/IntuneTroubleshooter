function Get-ITLocalAdministratorFact {
    <#
    .SYNOPSIS
        Who is in the local Administrators group, why, and which member nothing in the package explains.
    .DESCRIPTION
        Reads administrators.json (Read-ITAdministratorRecord): Local:Administrators in a package collected with
        New-IntuneDiagnosticPackage, Supplement:Administrators in an Autopilot collector ZIP (0.8.0). A package from Intune
        without a collector ZIP has none: Evidence is NoEvidence and Reason says so.

        Every member gets an Assessment:
        - Expected: the built-in account (SID ending in -500), the account Windows LAPS manages, a member a policy adds
          (LocalUsersAndGroups or RestrictedGroups), Domain Admins on a domain joined device, and up to two entries of
          Microsoft Entra ID without a name on a joined device (Windows adds two roles there).
        - Unexpected: any other local account. Only this makes a finding (Get-ITLocalAdministratorFinding), after the flows,
          when it is known what ran on the device and when setup was.
        - NotJudged: a user or group of a domain or of Microsoft Entra ID that no policy here explains, an account Windows
          setup uses, and a local account for which something needed to judge it could not be read. Why says which.

        The LAPS account is taken from the policy, which Windows LAPS reads from one root only, the first that holds a
        setting; and from the last event 10020 of its log, matched by RID, because LAPS can rename the account.

        When an account was created and added, and by whom, is from the Security log (events 4720 and 4732) when the package
        has them. Between two files of the collector it is known from the files themselves (SeenAfterUtc, SeenByUtc).
    .PARAMETER Identity
        The join and enrollment facts (Facts.Identity), for how the device is joined.
    .OUTPUTS
        IntuneTroubleshooter.LocalAdministratorFacts: Evidence (Read, Partial or NoEvidence), Reason, Source, CapturedUtc,
        Snapshots, Group, Members, Removed, Laps, Policy, EventLog, Join, Setup (filled by the analysis), NotRead,
        References, Problems.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Session, [AllowNull()] $Identity)
    $problems = New-Object 'System.Collections.Generic.List[object]'
    $result = [ordered]@{
        PSTypeName = 'IntuneTroubleshooter.LocalAdministratorFacts'
        Evidence = 'NoEvidence'; Reason = $null; Source = $null; CapturedUtc = $null; Snapshots = 0; Group = $null
        Members = [object[]]@(); Removed = [object[]]@(); Laps = $null; Policy = $null; EventLog = $null; Join = 'Unknown'; Setup = 'Unknown'
        NotRead = [object[]]@(); References = $null; Problems = [object[]]@()
    }
    $catalog = $null
    try { $catalog = Get-ITFactCatalog -Name LocalAdministrators }
    catch {
        Add-ITFactProblem -List $problems -Area 'LocalAdministrators' -Source 'Data/Facts/LocalAdministrators.json' -Message (Get-ITErrorText $_)
        $result.Reason = 'The data file about local administrators could not be read.'
        $result.Problems = $problems.ToArray()
        return [pscustomobject]$result
    }
    $result.References = Get-ITPropertyValue $catalog 'references'
    $join = [string](Get-ITPropertyValue (Get-ITPropertyValue $Identity 'Join') 'State')
    if ($join) { $result.Join = $join }

    # The files of the kind of collection that was taken last, in the order they were taken.
    $files = @()
    foreach ($name in 'Supplement:Administrators', 'Local:Administrators') {
        try {
            $read = Get-ITSourceData -Session $Session -Name $name
            $list = @(foreach ($item in $read) { if ($null -ne $item) { $item } })
            $result.Snapshots += $list.Count
            if ($list.Count -and ($files.Count -eq 0 -or $null -eq $files[-1].CapturedUtc -or $list[-1].CapturedUtc -gt $files[-1].CapturedUtc)) { $files = @($files) + $list }
            elseif ($list.Count) { $files = @($list) + $files }
            $status = @(Get-ITSourceStatus -Session $Session -Name $name)[0]
            foreach ($text in $status.Errors) { Add-ITFactProblem -List $problems -Area 'LocalAdministrators' -Source $name -Message $text }
            foreach ($text in $status.Warnings) { Add-ITFactProblem -List $problems -Area 'LocalAdministrators' -Source $name -Message $text -Kind Unrecognised }
        }
        catch { Add-ITFactProblem -List $problems -Area 'LocalAdministrators' -Source $name -Message (Get-ITErrorText $_) }
    }
    if ($files.Count -eq 0) {
        $local = $(if ($Session.PSObject.Properties['LocalCollection']) { $Session.LocalCollection })
        $recorded = Get-ITPropertyValue $local 'LocalAdministrators'
        $result.Reason = $(if ($problems.Count) { 'The list of local administrators could not be read.' }
            elseif ($recorded) { "The package does not hold the list of local administrators. The local collection recorded: $recorded" }
            else { 'The package does not hold the list of local administrators: Intune does not collect it. Packages collected with New-IntuneDiagnosticPackage, or with the Autopilot collector (0.8.0 or later), do.' })
        $result.Problems = $problems.ToArray()
        return [pscustomobject]$result
    }

    # The last file with a member list; without one, the last file, which then says why.
    $listed = @($files | Where-Object { $null -eq $_.Parts['members'].Error })
    $file = $(if ($listed.Count) { $listed[-1] } else { $files[-1] })
    $source = [string]$file.Path
    $result.Source = $source
    $result.CapturedUtc = $file.CapturedUtc
    $result.Group = $file.Parts['members'].Group
    if ($listed.Count -and $files[-1] -ne $file) { Add-ITFactProblem -List $problems -Area 'LocalAdministrators' -Source ([string]$files[-1].Path) -Message "The last list of members could not be read on the device, so an earlier one is used: $($files[-1].Parts['members'].Error)" }
    $labels = @{}
    foreach ($part in $catalog.parts) { $labels[[string]$part.id] = [string]$part.label }
    $result.NotRead = [object[]]@(foreach ($part in $file.Parts.Values) { if ($null -ne $part.Error) { [pscustomobject]@{ Part = $part.Name; Label = $labels[$part.Name]; Message = $part.Error } } })
    foreach ($entry in $result.NotRead) { Add-ITFactProblem -List $problems -Area 'LocalAdministrators' -Source $source -Message "On the device, $($entry.Label) could not be read: $($entry.Message)" }
    if (-not $listed.Count) {
        $result.Reason = "The members of the local Administrators group could not be read on the device: $($file.Parts['members'].Error)"
        $result.Problems = $problems.ToArray()
        return [pscustomobject]$result
    }
    $result.Evidence = $(if ($result.NotRead.Count) { 'Partial' } else { 'Read' })
    if ($result.NotRead.Count) { $result.Reason = "Not read on the device: $(@($result.NotRead | ForEach-Object { $_.Label }) -join ', ')." }

    $accounts = @{}
    foreach ($item in $file.Parts['accounts'].Items) { $sid = [string](Get-ITPropertyValue $item 'sid'); if ($sid) { $accounts[$sid] = $item } }
    $result.Laps = Get-ITLapsAccount -File $file -Account $accounts -Catalog $catalog
    $result.Policy = Get-ITAdministratorPolicy -File $file -Catalog $catalog -Problems $problems
    $events = $file.Parts['accountEvents']
    $result.EventLog = [pscustomobject]@{
        State    = $(if ($null -eq $events) { 'NotCollected' } elseif ($null -ne $events.Error) { 'NotRead' } else { 'Read' })
        FirstUtc = $(if ($null -ne $events) { $events.LogFirstUtc })
        Detail   = $(if ($null -ne $events) { $events.Error })
    }
    $facts = [pscustomobject]$result
    $members = @(foreach ($item in $file.Parts['members'].Items) { New-ITAdministratorMember -Item $item -Account $accounts -Facts $facts -File $file -Catalog $catalog })
    Set-ITAdministratorEntraRole -Members $members -Join $facts.Join
    foreach ($member in $members) {
        Set-ITAdministratorTime -Member $member -Files $listed -Events $(if ($null -ne $events) { $events.Items })
        if ($member.ReadError) { Add-ITFactProblem -List $problems -Area 'LocalAdministrators' -Source $source -Message "A member of the group ($(if ($member.Name) { $member.Name } else { 'without a name' })) was read only in part: $($member.ReadError)" }
    }
    $order = @{ Unexpected = 0; NotJudged = 1; Expected = 2 }
    $facts.Members = [object[]]@($members | Sort-Object @{ Expression = { $order[$_.Assessment] } }, @{ Expression = { $_.Enabled -eq $false } }, Name, Sid)
    # Who was a member in an earlier file of the collector and is not any more.
    $now = @($members | ForEach-Object { $_.Sid })
    $gone = [ordered]@{}
    foreach ($earlier in $listed) { foreach ($item in $earlier.Parts['members'].Items) { $sid = [string](Get-ITPropertyValue $item 'sid'); if ($sid -and $now -notcontains $sid) { $gone[$sid] = [pscustomobject]@{ Sid = $sid; Name = $(if (Get-ITPropertyValue $item 'name') { Format-ITFoundValue (Get-ITPropertyValue $item 'name') 120 }); LastSeenUtc = $earlier.CapturedUtc } } } }
    $facts.Removed = [object[]]@($gone.Values)
    $facts.Problems = $problems.ToArray()
    $facts
}

function Get-ITLapsAccount {
    <#
    .SYNOPSIS
        Which local account Windows LAPS manages: State (Managed, Disabled, NotConfigured or Unknown), the policy it uses,
        the account's SID and how it was recognised (Basis: Event, Policy or Name), and Detail in words.
    .DESCRIPTION
        Microsoft: LAPS reads its policy roots in one order and uses the first that has a setting; roots are never merged.
        BackupDirectory 0 or missing means disabled, and then nothing else counts. Without a name LAPS manages the built-in
        account, found by its SID; a name that no account has manages nothing. With automatic account management LAPS makes
        its own account, or uses the built-in one (Target 0), and the policy's account name is ignored.

        Unknown, or Managed without an account, means that no local account may be called unexpected: Open says why.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $File, [Parameter(Mandatory)][hashtable] $Account, [Parameter(Mandatory)] $Catalog)
    $laps = [pscustomobject]@{ PSTypeName = 'IntuneTroubleshooter.LapsAccount'; State = 'Unknown'; Root = $null; RootText = $null; ConfiguredName = $null; AccountSid = $null; AccountName = $null; Basis = $null; EventUtc = $null; EventRecord = $null; EventSid = $null; Open = $null; Detail = $null }
    $built = @($Account.Keys | Where-Object { $_ -match '^S-1-5-21-.*-500$' })
    $named = { param([string] $Sid) [string](Get-ITPropertyValue $Account[$Sid] 'name') }

    # The account of the last event 10020. Microsoft documents that it holds the name and the RID, not the fields' names:
    # a value that is an account's RID and another that is its name, else the only account whose RID is there. 500 alone
    # can be any number, so the built-in account needs its name too.
    $event10020 = $File.Parts['lapsEvents'].Items | Select-Object -First 1
    if ($null -ne $event10020) {
        $values = @(foreach ($entry in (Get-ITPropertyValue $event10020 'data')) { [string](Get-ITPropertyValue $entry 'value') })
        $fit = @(foreach ($sid in $Account.Keys) { if ($values -contains ($sid -replace '^.*-')) { $sid } })
        $both = @($fit | Where-Object { $values -contains (& $named $_) })
        if ($both.Count) { $fit = $both } else { $fit = @($fit | Where-Object { $_ -notmatch '-500$' }) }
        if ($fit.Count -eq 1) {
            $laps.EventSid = $fit[0]
            $laps.EventUtc = ConvertTo-ITUtcValue (Get-ITPropertyValue $event10020 'utc')
            $laps.EventRecord = Get-ITPropertyValue $event10020 'record'
        }
    }

    $part = $File.Parts['laps']
    if ($null -ne $part.Error) { $laps.Open = "the Windows LAPS policy could not be read ($($part.Error))"; $laps.Detail = 'The Windows LAPS policy could not be read, so which account it manages is not known.'; return $laps }
    $active = $null
    foreach ($root in $part.Items) {
        $failure = Get-ITPropertyValue $root 'error'
        if ($null -ne $failure) { $laps.Open = "a part of the Windows LAPS policy could not be read ($(Format-ITFoundValue $failure 200))"; $laps.Detail = 'A part of the Windows LAPS policy could not be read, so which account it manages is not known.'; return $laps }
        if ([int](ConvertTo-ITLapsNumber (Get-ITPropertyValue $root 'settings')) -gt 0) { $active = $root; break }
    }
    if ($null -eq $active) { $laps.State = 'NotConfigured'; $laps.Detail = 'No Windows LAPS policy was found on this device.'; return $laps }
    $laps.Root = Format-ITFoundValue (Get-ITPropertyValue $active 'root') 40
    # A policy root without a name has nothing to look up; it is then a policy this module does not know, as below.
    $laps.RootText = $(if ($laps.Root) { [string](Get-ITPropertyValue $Catalog.lapsRoots $laps.Root) })
    if (-not $laps.RootText) { $laps.RootText = "a policy this module does not know ('$($laps.Root)')" }
    $setting = Get-ITPropertyValue $active 'values'
    $number = { param([string] $Name) ConvertTo-ITLapsNumber (Get-ITPropertyValue $setting $Name) }
    $legacy = $laps.Root -eq 'Legacy'
    if ($(if ($legacy) { (& $number 'AdmPwdEnabled') -ne 1 } else { (& $number 'BackupDirectory') -notin 1, 2 })) {
        $laps.State = 'Disabled'
        $laps.Detail = "Windows LAPS has a policy from $($laps.RootText), but it is turned off."
        return $laps
    }
    $laps.State = 'Managed'
    $name = [string](Get-ITPropertyValue $setting $(if ($legacy) { 'AdminAccountName' } else { 'AdministratorAccountName' }))
    $found = @()
    if (-not $legacy -and (& $number 'AutomaticAccountManagementEnabled') -eq 1) {
        if ((& $number 'AutomaticAccountManagementTarget') -eq 0) { $found = $built; $laps.Basis = 'Policy' }
        else {
            $prefix = [string](Get-ITPropertyValue $setting 'AutomaticAccountManagementNameOrPrefix')
            if (-not $prefix) { $prefix = [string]$Catalog.lapsDefaultName }
            $laps.ConfiguredName = Format-ITFoundValue $prefix 60
            $random = (& $number 'AutomaticAccountManagementRandomizeName') -eq 1
            $pattern = '^' + [regex]::Escape($prefix) + $(if ($random) { "\d{$($Catalog.lapsRandomDigits)}" }) + '$'
            $found = @($Account.Keys | Where-Object { (& $named $_) -match $pattern })
            $laps.Basis = $(if ($random) { 'Name' } else { 'Policy' })
            if ($laps.EventSid) { $found = @($laps.EventSid); $laps.Basis = 'Event' }
            if ($found.Count -ne 1) { $found = @(); $laps.Open = 'Windows LAPS makes an account of its own on this device, and the package does not show which one it is' }
        }
    }
    elseif ($name) {
        $laps.ConfiguredName = Format-ITFoundValue $name 60
        $laps.Basis = 'Policy'
        $found = @($Account.Keys | Where-Object { (& $named $_) -eq $name })
    }
    else { $found = $built; $laps.Basis = 'Policy' }
    if ($null -ne $File.Parts['accounts'].Error) { $laps.Open = "the local accounts could not be read ($($File.Parts['accounts'].Error))" }
    if ($found.Count -eq 1) {
        $laps.AccountSid = $found[0]
        $laps.AccountName = Format-ITFoundValue (& $named $found[0]) 60
        if ($laps.EventSid -eq $laps.AccountSid) { $laps.Basis = 'Event' }
        $laps.Detail = "Windows LAPS manages $($laps.AccountName), by a policy from $($laps.RootText)."
    }
    else {
        $laps.Basis = $null
        $laps.Detail = $(if ($laps.Open) { "Windows LAPS is turned on by a policy from $($laps.RootText), but $($laps.Open)." }
            elseif ($laps.ConfiguredName) { "The LAPS policy names the account $($laps.ConfiguredName), but this device has no account with that name, so Windows LAPS manages none." }
            else { "Windows LAPS is turned on by a policy from $($laps.RootText), but the built-in account was not found." })
    }
    $laps
}

function ConvertTo-ITLapsNumber {
    <#
    .SYNOPSIS
        A policy number as an int, or nothing when it is missing or not a number.
    #>
    param($Value)
    $number = 0
    if ($null -ne $Value -and [int]::TryParse("$Value", [ref] $number)) { $number }
}

function Get-ITAdministratorPolicy {
    <#
    .SYNOPSIS
        The members that the policies LocalUsersAndGroups/Configure and RestrictedGroups/ConfigureGroupMembership give the
        local Administrators group: State (Read, None or Unknown), Entries (Member, Policy) and Replaces.
    .DESCRIPTION
        The group is named by its SID, by its name on the device, by Administrators, or, as in Microsoft's own examples, by
        a SID ending in -500. A policy that cannot be read makes the state Unknown.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $File, [Parameter(Mandatory)] $Catalog, [Parameter(Mandatory)][AllowEmptyCollection()] $Problems)
    $part = $File.Parts['policy']
    $policy = [pscustomobject]@{ PSTypeName = 'IntuneTroubleshooter.AdministratorPolicy'; State = 'Unknown'; Entries = [object[]]@(); Replaces = $false; Detail = $part.Error }
    if ($null -ne $part.Error) { return $policy }
    $policy.State = 'None'
    $entries = New-Object 'System.Collections.Generic.List[object]'
    foreach ($item in $part.Items) {
        $name = Format-ITFoundValue "$(Get-ITPropertyValue $item 'area')/$(Get-ITPropertyValue $item 'setting')" 80
        try {
            $document = ConvertFrom-ITXml -Text ([string](Get-ITPropertyValue $item 'value'))
            foreach ($group in $document.GetElementsByTagName('accessgroup')) {
                $target = $group.GetAttribute('desc').Trim().TrimStart('*')
                if (-not ($target -in $Catalog.group, 'Administrators', $File.Parts['members'].Group -or $target -match '^S-1-5-21-.*-500$')) { continue }
                if ($policy.State -eq 'None') { $policy.State = 'Read' }
                $restricted = $name -like 'RestrictedGroups/*'
                foreach ($action in $group.GetElementsByTagName('group')) { if ($action.GetAttribute('action') -eq 'R') { $policy.Replaces = $true } }
                if ($restricted) { $policy.Replaces = $true }
                foreach ($add in $group.GetElementsByTagName($(if ($restricted) { 'member' } else { 'add' }))) {
                    $member = $add.GetAttribute($(if ($restricted) { 'name' } else { 'member' })).Trim().TrimStart('*')
                    if ($member) { $entries.Add([pscustomobject]@{ Member = $member; Policy = $name }) }
                }
            }
        }
        catch {
            $policy.State = 'Unknown'
            $policy.Detail = "$name is not XML this module can read."
            Add-ITFactProblem -List $Problems -Area 'LocalAdministrators' -Source $name -Message "The policy could not be read: $(Get-ITErrorText $_)" -Kind Unrecognised
        }
    }
    $policy.Entries = $entries.ToArray()
    $policy
}

function New-ITAdministratorMember {
    <#
    .SYNOPSIS
        One member of the group: what it is, whether it is expected, and why.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Creates an in-memory object only.')]
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Item, [Parameter(Mandatory)][hashtable] $Account, [Parameter(Mandatory)] $Facts, [Parameter(Mandatory)] $File, [Parameter(Mandatory)] $Catalog)
    $sid = [string](Get-ITPropertyValue $Item 'sid')
    $full = [string](Get-ITPropertyValue $Item 'name')
    $local = $(if ($sid -and $Account.ContainsKey($sid)) { $Account[$sid] })
    $name = $(if ($null -ne $local) { [string](Get-ITPropertyValue $local 'name') } else { $full })
    $disabled = Get-ITPropertyValue $local 'disabled'
    $class = [string](Get-ITPropertyValue $Item 'class')
    $failure = Get-ITPropertyValue $Item 'error'
    $member = [pscustomobject]@{
        PSTypeName = 'IntuneTroubleshooter.LocalAdministrator'
        Sid = $(if ($sid) { Format-ITFoundValue $sid 100 }); Name = $(if ($name) { Format-ITFoundValue $name 120 }); Kind = 'Unknown'; Type = 'Not known'
        Enabled = $(if ($disabled -is [bool]) { -not $disabled })
        Assessment = 'NotJudged'; Rule = 'unknown'; Why = $null; Policy = $null
        CreatedUtc = $null; CreatedBy = $null; CreatedBySystem = $null; AddedUtc = $null; AddedBy = $null; AddedBySystem = $null
        SeenAfterUtc = $null; SeenByUtc = $null; When = 'Unknown'; WhenText = $null; Running = [object[]]@()
        Records = [object[]]@(); ReadError = $(if ($null -ne $failure) { Format-ITFoundValue $failure 300 })
    }
    $set = { param([string] $Assessment, [string] $Rule, [string] $Why) $member.Assessment = $Assessment; $member.Rule = $Rule; $member.Why = $Why }

    if ($null -ne $local) { $member.Kind = 'Local'; $member.Type = 'Local account' }
    elseif ($sid -match '^S-1-12-1-') { $member.Kind = 'Entra'; $member.Type = $(if (-not $name) { 'Microsoft Entra role or group' } elseif ($class -eq 'Group') { 'Microsoft Entra group' } else { 'Microsoft Entra user' }) }
    elseif ($sid -match '^S-1-5-21-') { $member.Kind = 'Domain'; $member.Type = $(if ($class -eq 'Group') { 'Group' } elseif ($class -eq 'User') { 'User' } else { 'User or group' }) + ' outside this device' }
    elseif ($sid) { $member.Kind = 'Windows'; $member.Type = 'Group or account of Windows' }

    # The policy that adds it: by SID, by full name, or, for a local account, by its name alone.
    foreach ($entry in $Facts.Policy.Entries) {
        $wanted = $entry.Member
        if (($sid -and $wanted -eq $sid) -or ($full -and $wanted -eq $full) -or ($null -ne $local -and $name -and ($wanted -eq $name -or $wanted -eq ".\$name"))) { $member.Policy = $entry.Policy; break }
    }
    $laps = $Facts.Laps
    if ($null -ne $local -and $sid -match '-500$') {
        $member.Type = 'Built-in account'
        $isLaps = $laps.AccountSid -eq $sid
        & $set 'Expected' 'builtin' "The built-in administrator account of Windows.$(if ($isLaps) { ' Windows LAPS manages it.' } elseif ($member.Enabled -eq $true) { ' It is enabled' + $(if ($laps.Open) { '.' } else { ', and Windows LAPS does not manage it.' }) })"
    }
    elseif ($laps.AccountSid -and $laps.AccountSid -eq $sid) { & $set 'Expected' 'laps' 'Windows LAPS manages this account.' }
    elseif ($member.Policy) { & $set 'Expected' 'policy' "The policy $($member.Policy) adds it." }
    elseif ($null -ne $local) {
        if ($Catalog.setupAccounts -contains $name) { & $set 'NotJudged' 'setup' 'Windows setup uses an account with this name for itself, and can leave it behind.' }
        elseif ($laps.EventSid -eq $sid) { & $set 'NotJudged' 'lapsEarlier' "Windows LAPS set the password of this account before, but does not manage it now." }
        elseif ($laps.Open) { & $set 'NotJudged' 'lapsOpen' "Nothing found explains it, but it may be the account of Windows LAPS: $($laps.Open)." }
        elseif ($Facts.Policy.State -eq 'Unknown') { & $set 'NotJudged' 'policyOpen' 'Nothing found explains it, but the policies that set the members could not be read, so one of them may.' }
        else { & $set 'Unexpected' 'local' 'Nothing in this package explains it: it is not the built-in account, Windows LAPS does not manage it, and no policy adds it.' }
    }
    elseif ($member.Kind -eq 'Domain' -and $sid -match '-512$' -and $Facts.Join -in 'HybridJoined', 'DomainJoined') { & $set 'Expected' 'domainAdmins' 'Domain Admins: Windows adds this group when a device joins a domain.' }
    elseif ($member.Kind -eq 'Entra' -and $name -and $class -ne 'Group') { & $set 'NotJudged' 'entraUser' 'No policy in this package adds this user. Windows adds the user who joins the device, unless the Autopilot profile prevents it.' }
    elseif ($member.Kind -eq 'Domain' -and $null -ne $File.Parts['accounts'].Error) { $member.Kind = 'Unknown'; $member.Type = 'Not known'; & $set 'NotJudged' 'accountsOpen' 'The local accounts could not be read, so whether it is one of them is not known.' }
    elseif ($sid) { & $set 'NotJudged' 'other' 'No policy in this package adds it.' }
    else { & $set 'NotJudged' 'noSid' 'Its security identifier could not be read, so what it is cannot be said.' }
    $member
}

function Set-ITAdministratorEntraRole {
    <#
    .SYNOPSIS
        Marks the entries of Microsoft Entra ID without a name as the two roles Windows adds at join, when there are at most
        two of them on a joined device. With more, which ones are the roles cannot be told, so none is judged.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Changes in-memory objects only.')]
    [CmdletBinding()]
    param([AllowEmptyCollection()][object[]] $Members = @(), [string] $Join)
    $unnamed = @($Members | Where-Object { $_.Kind -eq 'Entra' -and -not $_.Name -and $_.Rule -ne 'policy' })
    foreach ($member in $unnamed) {
        if ($Join -eq 'EntraJoined' -and $unnamed.Count -le 2) {
            $member.Assessment = 'Expected'
            $member.Rule = 'entraRole'
            $member.Why = 'Windows adds two Microsoft Entra roles when a device joins. Roles have no name on the device, so that it is one of them is taken from its identifier and the number of entries.'
        }
        else { $member.Why = 'No policy in this package adds it. It can be a role that Windows adds when a device joins, or a group: it has no name on the device.' }
    }
}

function Set-ITAdministratorTime {
    <#
    .SYNOPSIS
        When a member was created and added, and by whom: from the account events, and from the collector's files.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Changes an in-memory object only.')]
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Member, [AllowEmptyCollection()][object[]] $Files = @(), [AllowNull()] $Events)
    if (-not $Member.Sid) { return }
    $records = New-Object 'System.Collections.Generic.List[object]'
    # The last of each: an account that was removed and added again is a member since then.
    foreach ($id in 4720, 4732) {
        $last = $null
        foreach ($entry in $Events) {
            if ($null -eq $entry -or [string](Get-ITPropertyValue $entry 'id') -ne "$id" -or [string](Get-ITPropertyValue $entry 'sid') -ne $Member.Sid) { continue }
            $time = ConvertTo-ITUtcValue (Get-ITPropertyValue $entry 'utc')
            if ($time -is [datetime] -and ($null -eq $last -or $time -gt $last.Utc)) { $last = [pscustomobject]@{ Utc = $time; Entry = $entry } }
        }
        if ($null -eq $last) { continue }
        $system = [string](Get-ITPropertyValue $last.Entry 'bySid') -eq 'S-1-5-18'
        $by = $(if ($system) { 'the SYSTEM account' } elseif (Get-ITPropertyValue $last.Entry 'byName') { Format-ITFoundValue (Get-ITPropertyValue $last.Entry 'byName') 120 })
        $field = $(if ($id -eq 4720) { 'Created' } else { 'Added' })
        $Member."${field}Utc" = $last.Utc
        $Member."${field}By" = $by
        $Member."${field}BySystem" = $system
        $records.Add([pscustomobject]@{ EventId = $id; Record = Get-ITPropertyValue $last.Entry 'record'; TimeUtc = $last.Utc; Text = "$(if ($id -eq 4720) { 'A user account was created' } else { 'A member was added to the local Administrators group' }): $(if ($Member.Name) { $Member.Name } else { $Member.Sid })$(if ($by) { ", by $by" })" })
    }
    $Member.Records = $records.ToArray()
    # The first file that has it since it was last missing.
    $before = $null
    $first = $null
    foreach ($file in $Files) {
        $there = @($file.Parts['members'].Items | Where-Object { [string](Get-ITPropertyValue $_ 'sid') -eq $Member.Sid }).Count -gt 0
        if (-not $there) { $before = $file.CapturedUtc; $first = $null }
        elseif ($null -eq $first) { $first = $file.CapturedUtc }
    }
    if ($null -ne $before -and $null -ne $first) { $Member.SeenAfterUtc = $before; $Member.SeenByUtc = $first }
}
