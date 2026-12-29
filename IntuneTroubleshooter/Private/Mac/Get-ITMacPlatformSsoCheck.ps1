function Get-ITMacPasswordPolicyCheck {
    <#
    .SYNOPSIS
        Whether the passcode settings on the Mac ask for more than Microsoft Entra ID asks of a password. It matters with the
        Platform SSO method Password only, which keeps the two passwords the same.
    .DESCRIPTION
        Microsoft says that the password might not sync, and that users are denied access, when the policies do not match.
        The password policy of Microsoft Entra ID for cloud accounts is fixed and documented, so the installed passcode
        payloads (Facts.Settings) are compared with that, by the rules in IdentityMac.json (passwordPolicy.rules).

        What this cannot see: the policy of an account that is synced from Active Directory, which follows that directory; a
        passcode asked for by a declaration or by a compliance policy, which is in no profile. So a difference is possible
        trouble, never proof of it.
    .OUTPUTS
        An object with State (NotUsed: another method, or none; NotKnown; None: no passcode payload; Match; Stricter), Text,
        Items (Setting, Profile, Text) and Source.
    #>
    [CmdletBinding()]
    param([AllowNull()] $Settings, [bool] $SettingsRead, [AllowEmptyCollection()][object[]] $Asking = @(), [Parameter(Mandatory)] $Catalog, [Parameter(Mandatory)][AllowEmptyCollection()] $Problems, [string] $Source)
    $words = Get-ITPropertyValue $Catalog 'passwordPolicy'
    $out = [pscustomobject]@{ State = 'NotUsed'; Text = $null; Profile = $null; Items = [object[]]@(); Source = $Source }
    if (-not $SettingsRead) { $out.State = 'NotKnown'; $out.Text = 'The installed profiles were not read, so the passcode settings are not known.'; return $out }
    $password = @($Asking | Where-Object { $_.Method -ceq [string]$words.method }) | Select-Object -First 1
    if ($null -eq $password) { $out.Text = 'No Platform SSO profile uses the Password method, so the passwords are not kept the same.'; return $out }
    $out.Profile = [string]$password.Profile
    $rows = @(Get-ITPropertyList $Settings 'Settings' | Where-Object { [string]$_.PayloadType -ceq [string]$words.payloadType })
    if ($rows.Count -eq 0) { $out.State = 'None'; $out.Text = 'No installed profile has passcode settings.'; return $out }
    $items = New-Object 'System.Collections.Generic.List[object]'
    foreach ($row in $rows) {
        $name = [string]$row.Setting
        foreach ($rule in @(Get-ITPropertyList $words 'rules')) {
            $setting = [string]$rule.setting
            $hit = $false
            if ($rule.test -ceq 'present') { $hit = $name -ceq $setting -or $name.StartsWith("$setting.", [System.StringComparison]::Ordinal) }
            elseif ($name -cne $setting) { continue }
            elseif ($rule.test -ceq 'false') {
                if ($row.Value -is [bool]) { $hit = -not $row.Value }
                else { Add-ITFactProblem -List $Problems -Area 'Identity' -Source $Source -Kind Unrecognised -Message "The passcode setting $setting has the value '$(Format-ITFoundValue ([string]$row.ValueDisplay) 60)', not true or false, so it is not compared." }
            }
            else {
                $number = [long]0
                if ([long]::TryParse([string]$row.Value, [System.Globalization.NumberStyles]::AllowLeadingSign, [cultureinfo]::InvariantCulture, [ref] $number)) { $hit = $number -gt [long]$rule.above }
                else { Add-ITFactProblem -List $Problems -Area 'Identity' -Source $Source -Kind Unrecognised -Message "The passcode setting $setting has the value '$(Format-ITFoundValue ([string]$row.ValueDisplay) 60)', not a number, so it is not compared." }
            }
            if (-not $hit) { continue }
            $said = ([string]$rule.text).Replace('{value}', [string]$row.ValueDisplay)
            # A dictionary is several rows, and is one requirement.
            if (@($items | Where-Object { $_.Setting -ceq $setting -and $_.Text -ceq $said }).Count -eq 0) { $items.Add([pscustomobject]@{ Setting = $setting; Profile = [string]$row.Profile; Text = $said }) }
        }
    }
    $out.Items = [object[]]$items.ToArray()
    if ($items.Count) { $out.State = 'Stricter'; $out.Text = 'The passcode settings ask for more than Microsoft Entra ID asks of a cloud account.' }
    else { $out.State = 'Match'; $out.Text = 'The passcode settings that are compared ask for no more than Microsoft Entra ID does.' }
    $out
}

function Get-ITMacSsoDuringSetup {
    <#
    .SYNOPSIS
        Whether a profile asked for the registration with Platform SSO in Setup Assistant, and whether the Mac did it.
    .DESCRIPTION
        The setting is EnableRegistrationDuringSetup of a Platform SSO profile. It says something about this Mac only when the
        Mac enrolled through Automated Device Enrollment, in Setup Assistant, and the profile was there before that ended. A
        profile that was replaced since has the later date, so what was asked on the day is then not known.

        NotDone needs a record: the Mac is not registered now and Company Portal's log never shows it as registered (Seen is
        false: it could have been registered before the log begins), or the log has a check after Setup Assistant that did
        not find it registered, before the first one that did (Seen is true).

        Faults names what Microsoft or Apple asks for and the Mac did not have, as far as a Mac package shows it. The
        enrollment policy (user affinity, authentication, Await final configuration) is in Intune only.
    .OUTPUTS
        An object with State (NotAsked, NotApplicable, NotKnown, Done, NotDone), Seen, Text, Profile and Faults.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Session, [AllowEmptyCollection()][object[]] $Asking = @(), [AllowNull()][string] $Through, [Parameter(Mandatory)] $Device, [Parameter(Mandatory)] $Portal, [Parameter(Mandatory)] $PortalLog, [AllowNull()] $MacOSMajor, [Parameter(Mandatory)] $Catalog)
    $words = Get-ITPropertyValue $Catalog 'registrationDuringSetup'
    $out = [pscustomobject]@{ State = 'NotAsked'; Seen = $false; Text = 'No installed profile asks for the registration in Setup Assistant.'; Profile = $null; Faults = [string[]]@() }
    $entry = @($Asking | Where-Object { $_.DuringSetup -eq $true }) | Select-Object -First 1
    if ($null -eq $entry) { return $out }
    $out.Profile = [string]$entry.Profile
    if ($Through -cne 'AutomatedDeviceEnrollment') { $out.State = 'NotApplicable'; $out.Text = 'A profile asks for it, but the Mac is not known to have enrolled through Automated Device Enrollment, which it needs.'; return $out }
    $evidence = Get-ITMacSetupEvidence -Session $Session
    $finished = $evidence.FinishedUtc
    if ($evidence.Order -ceq 'After') { $out.State = 'NotApplicable'; $out.Text = 'A profile asks for it, but the Mac enrolled after Setup Assistant had finished.'; return $out }
    $out.State = 'NotKnown'
    if ($evidence.Order -cne 'During' -or $finished -isnot [datetime]) { $out.Text = 'A profile asks for it. When Setup Assistant finished is not known, so whether it was done there is not known either.'; return $out }
    if ($entry.InstalledUtc -isnot [datetime] -or $entry.InstalledUtc -gt $finished) { $out.Text = 'A profile asks for it, but the profile on the Mac was installed after Setup Assistant finished. What was asked for during the setup is not in the package.'; return $out }

    $first = $null; $before = $null
    foreach ($run in @(Get-ITPropertyList $PortalLog 'History')) {
        # A status from before this enrollment is about another registration.
        if ($null -eq $run -or ($evidence.EnrolledUtc -is [datetime] -and $run.LastUtc -lt $evidence.EnrolledUtc)) { continue }
        if ($run.State -ceq 'Registered') { $first = $run; break }
        # Only a status this module knows as "not registered" speaks against the registration.
        if ($run.State -ceq 'NotEnabled' -and $run.LastUtc -gt $finished) { $before = $run }
    }
    if ($null -ne $first -and $first.FirstUtc -le $finished) { $out.State = 'Done'; $out.Text = 'A profile asked for it, and Company Portal''s log shows the Mac as registered before Setup Assistant finished.'; return $out }
    if ($null -ne $first -and $null -eq $before) { $out.Text = 'A profile asked for it. The Mac was registered later than that at the latest; no record shows whether it was in Setup Assistant.'; return $out }
    if ($null -eq $first -and [string]$Device.State -ceq 'Registered' -and $null -eq $before) { $out.Text = 'A profile asked for it, and the Mac is registered now. When it was registered is not in the package.'; return $out }
    if ($null -eq $before -and [string]$Device.State -cne 'NotRegistered') { $out.Text = 'A profile asked for it. Whether the Mac is registered is not known.'; return $out }

    $out.State = 'NotDone'
    $out.Seen = $null -ne $before
    $out.Text = $(if ($out.Seen) { "A profile asked for it. Company Portal's log shows that the Mac was not registered at $(Format-ITMacFindingTime $before.LastUtc), after Setup Assistant had finished." } else { 'A profile asked for it. The Mac is not registered now, and no record shows that it ever was.' })
    $faults = New-Object 'System.Collections.Generic.List[string]'
    if ($null -ne $MacOSMajor -and $MacOSMajor -lt [int]$words.fromMacOS) { $faults.Add("This Mac has macOS $MacOSMajor, and the registration in Setup Assistant needs macOS $($words.fromMacOS) or later.") }
    if ($entry.SharedDeviceKeys -ne $true) { $faults.Add('Use Shared Device Keys is not on in the profile, and Apple requires it for this.') }
    if ($entry.Method -ceq 'Password' -and $entry.CreateFirstUser -eq $false) { $faults.Add('The profile uses the Password method with Enable Create First User During Setup off; Microsoft says to turn it on for that method.') }
    $have = $null; $need = $null
    if ([string]$Portal.State -ceq 'Missing') { $faults.Add('Company Portal, which holds the extension, is not installed.') }
    elseif ([version]::TryParse([string]$Portal.Version, [ref] $have) -and [version]::TryParse([string]$words.companyPortalMinimum, [ref] $need) -and $have -lt $need) { $faults.Add("Company Portal is version $($Portal.Version), and this needs $need or newer.") }
    $out.Faults = [string[]]$faults.ToArray()
    $out
}

function Get-ITMacAssociatedDomain {
    <#
    .SYNOPSIS
        Whether macOS has approved Microsoft's sign-in addresses for Company Portal, which it needs before it starts the single
        sign-on extension for them.
    .DESCRIPTION
        From the collector's list of "swcutil show" (commands/associated-domains.json, collector 0.1.10 or later), which holds
        Company Portal's records for single sign-on only. An address is:
        - Approved: macOS says approved. An error beside it, of a later check, is shown and changes nothing.
        - Failed: macOS says denied, or has not decided and names an error.
        - Undecided: not decided, without an error. macOS may not have checked yet.
        - NotListed: Company Portal has no record for it.
        - Unrecognised: a word this module does not know, which is quoted.
        The State of all looks only at the addresses every tenant uses (IdentityMac.json, associatedDomains.domains). The ones
        of national clouds are listed when macOS has trouble with them, as a tenant there needs them.

        Apple documents neither the output nor its error codes, so a code is quoted and not explained.
    .OUTPUTS
        An object with State (NotUsed: no profile for Microsoft's extension; NotKnown; Approved; Failed; Undecided), Text, Items
        (Domain, Main, State, Error, Retries, CheckedUtc, Text) and Source.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Session, [AllowNull()][string] $ProfileName, [Parameter(Mandatory)] $Catalog, [Parameter(Mandatory)][AllowEmptyCollection()] $Problems)
    $words = Get-ITPropertyValue $Catalog 'associatedDomains'
    $read = Read-ITMacJson -Session $Session -Path 'commands/associated-domains.json' -Request 'swcutil show'
    $out = [pscustomobject]@{ State = 'NotKnown'; Text = $null; Profile = $ProfileName; Items = [object[]]@(); Source = $read.Path }
    if (-not $ProfileName) { $out.State = 'NotUsed'; $out.Text = 'No installed profile sets up Microsoft''s single sign-on extension.' }
    if ($read.Error) {
        Add-ITFactProblem -List $Problems -Area 'Identity' -Source $read.Path -Message $read.Error
        if ($ProfileName) { $out.Text = "The list of approved addresses could not be read: $($read.Error)" }
        return $out
    }
    if (-not $read.Found) {
        if ($ProfileName) { $out.Text = $(if ($read.Outcome) { [string]$read.Reason } else { 'The package has no list of the addresses macOS approved. The collector reads it from version 0.1.10 on.' }) }
        return $out
    }
    if ($null -eq (Get-ITPropertyValue $read.Data 'records') -or $null -eq $read.Data.PSObject.Properties['entries']) {
        Add-ITFactProblem -List $Problems -Area 'Identity' -Source $read.Path -Kind Unrecognised -Message 'The list of addresses macOS approved is not in the form this module reads.'
        if ($ProfileName) { $out.Text = 'The list of approved addresses is not in the form this module reads.' }
        return $out
    }
    $main = @(Get-ITPropertyList $words 'domains' | ForEach-Object { [string]$_ })
    $entries = @(Get-ITPropertyList $read.Data 'entries' | Where-Object { $null -ne $_ })
    $rank = @{ Approved = 0; Undecided = 1; Unrecognised = 2; Failed = 3 }
    $seen = [ordered]@{}
    foreach ($entry in $entries) {
        $domain = [string](Get-ITPropertyValue $entry 'domain')
        if (-not $domain) { continue }
        $approval = [string](Get-ITPropertyValue $entry 'approval')
        $code = [string](Get-ITPropertyValue $entry 'error')
        $retries = [string](Get-ITPropertyValue $entry 'retries')
        $checked = ConvertTo-ITUtcValue (Get-ITPropertyValue $entry 'lastCheckedUtc')
        $state = $(
            if ($approval -ceq [string]$words.approved) { 'Approved' }
            elseif ($approval -ceq [string]$words.denied) { 'Failed' }
            elseif ($approval -ceq [string]$words.undecided -or -not $approval) { if ($code) { 'Failed' } else { 'Undecided' } }
            else { 'Unrecognised' })
        $said = $(switch ($state) { 'Approved' { 'approved' } 'Undecided' { 'not decided yet' } 'Unrecognised' { "'$(Format-ITFoundValue $approval 40)', which this module does not know" } default { if ($approval -ceq [string]$words.denied) { 'denied' } else { 'not approved' } } })
        $codeText = $(if ($code -ceq '?') { 'an error in a form the collector does not keep' } elseif ($code) { "error $(Format-ITFoundValue $code 80)" })
        $more = @($(if ($codeText) { $codeText }); $(if ($retries -match '^\d+$' -and $retries -ne '0') { "$retries $(if ($retries -eq '1') { 'retry' } else { 'retries' })" }); $(if ($checked -is [datetime]) { "last checked $(Format-ITMacFindingTime $checked)" }))
        $item = [pscustomobject]@{
            Domain = $domain; Main = ($main -ccontains $domain); State = $state; Error = $(if ($code) { $code }); Retries = $(if ($retries) { $retries }); CheckedUtc = $checked
            Text = "$(Format-ITFoundValue $domain 100): $said$(if (@($more).Count) { " ($($more -join ', '))" })."
        }
        if ($state -eq 'Unrecognised') { Add-ITFactProblem -List $Problems -Area 'Identity' -Source $read.Path -Kind Unrecognised -Message "macOS gives the approval of $(Format-ITFoundValue $domain 100) as $said." }
        # A domain can have more than one record: the one with the most trouble counts.
        if (-not $seen.Contains($domain) -or $rank[$state] -gt $rank[[string]$seen[$domain].State]) { $seen[$domain] = $item }
    }
    $items = New-Object 'System.Collections.Generic.List[object]'
    foreach ($domain in $main) {
        if ($seen.Contains($domain)) { $items.Add($seen[$domain]) }
        else { $items.Add([pscustomobject]@{ Domain = $domain; Main = $true; State = 'NotListed'; Error = $null; Retries = $null; CheckedUtc = $null; Text = "${domain}: Company Portal has no record for it." }) }
    }
    $mainStates = @($items | ForEach-Object { $_.State })
    foreach ($domain in $seen.Keys) { if (-not $seen[$domain].Main -and $seen[$domain].State -in 'Failed', 'Unrecognised') { $items.Add($seen[$domain]) } }
    $out.Items = [object[]]$items.ToArray()
    if (-not $ProfileName) { return $out }
    if ($mainStates -contains 'Failed') { $out.State = 'Failed'; $out.Text = 'macOS has not approved every Microsoft sign-in address for Company Portal.' }
    elseif (@($mainStates | Where-Object { $_ -ne 'Approved' }).Count -eq 0) { $out.State = 'Approved'; $out.Text = 'macOS has approved Microsoft''s sign-in addresses for Company Portal.' }
    elseif (@($mainStates | Where-Object { $_ -ne 'NotListed' }).Count -eq 0) { $out.State = 'Undecided'; $out.Text = 'macOS lists no Microsoft sign-in address for Company Portal, which it needs before it starts the extension.' }
    else { $out.State = 'Undecided'; $out.Text = 'macOS does not show an approval for every Microsoft sign-in address, and no error that says why.' }
    $out
}
