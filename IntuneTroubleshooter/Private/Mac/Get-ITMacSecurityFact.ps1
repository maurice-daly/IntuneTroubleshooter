function Read-ITMacProtectionStatus {
    <#
    .SYNOPSIS
        Reads the collector's commands/protection.txt: System Integrity Protection, Gatekeeper, the firewall and the
        system extensions, as csrutil, spctl, socketfilterfw and systemextensionsctl print them.
    .DESCRIPTION
        Each of the three states is On, Off, Unrecognised (the line is there and says something this module does not
        know: Raw quotes it) or Missing (no such line). Extensions holds one row per system extension, with the
        category from the heading above it. A line in no known form is counted in Odd, never dropped without a word.
    #>
    [CmdletBinding()]
    param([AllowNull()][string] $Text)
    $part = { [pscustomobject]@{ State = 'Missing'; Raw = $null } }
    $result = [pscustomobject]@{ Sip = (& $part); Gatekeeper = (& $part); Firewall = (& $part); ExtensionCount = $null; Extensions = @(); Odd = 0 }
    if (-not $Text) { return $result }
    $rows = New-Object 'System.Collections.Generic.List[object]'
    $category = $null
    foreach ($line in ($Text -split "`r?`n")) {
        $trimmed = $line.Trim()
        if (-not $trimmed) { continue }
        if ($trimmed -match '^System Integrity Protection status:\s*(?<value>.+?)\.?$') {
            $result.Sip.Raw = $trimmed
            $result.Sip.State = $(if ($Matches['value'] -ceq 'enabled') { 'On' } elseif ($Matches['value'] -ceq 'disabled') { 'Off' } else { 'Unrecognised' })
            continue
        }
        if ($trimmed -match '^assessments (?<value>enabled|disabled)$') { $result.Gatekeeper.Raw = $trimmed; $result.Gatekeeper.State = $(if ($Matches['value'] -ceq 'enabled') { 'On' } else { 'Off' }); continue }
        if ($trimmed -match '^Firewall is (?<value>\w+)') {
            $result.Firewall.Raw = $trimmed
            $result.Firewall.State = $(if ($Matches['value'] -ceq 'enabled' -or $Matches['value'] -ceq 'blocking') { 'On' } elseif ($Matches['value'] -ceq 'disabled') { 'Off' } else { 'Unrecognised' })
            continue
        }
        if ($trimmed -match '^(?<count>\d+) extension\(s\)$') {
            # TryParse, not a cast: a count that [int] cannot hold is a line this module does not read (Odd), not the end of the security facts.
            $count = 0
            if ([int]::TryParse($Matches['count'], [System.Globalization.NumberStyles]::None, [cultureinfo]::InvariantCulture, [ref] $count)) { $result.ExtensionCount = $count } else { $result.Odd++ }
            continue
        }
        if ($trimmed -match '^--- (?<category>\S+)') { $category = $Matches['category'] -replace '^com\.apple\.system_extension\.', ''; continue }
        if ($trimmed -match '^enabled\s+active\s+teamID') { continue }
        $cells = $line -split "`t"
        if ($cells.Count -ge 6 -and $cells[3] -match '^(?<bundle>\S+)\s+\((?<version>[^)]*)\)$') {
            $rows.Add([pscustomobject]@{
                    Category = $category; Enabled = ($cells[0].Trim() -eq '*'); Active = ($cells[1].Trim() -eq '*'); TeamIdentifier = $cells[2].Trim()
                    BundleIdentifier = $Matches['bundle']; Version = ($Matches['version'] -split '/')[0]; Name = $cells[4].Trim(); State = ($cells[5].Trim() -replace '^\[|\]$', '')
                })
            continue
        }
        $result.Odd++
    }
    $result.Extensions = [object[]]$rows.ToArray()
    $result
}

function Get-ITMacSecurityFact {
    <#
    .SYNOPSIS
        What a Mac package says about FileVault and about the protection built into macOS (System Integrity Protection,
        Gatekeeper, the firewall, system extensions), beside what the installed profiles ask for.
    .DESCRIPTION
        Read from the collector's commands: fdesetup status, showdeferralinfo, haspersonalrecoverykey and list
        -extended; the secure token of each administrator and (collector 0.1.7 or later) of the signed-in user; csrutil,
        spctl, the firewall's state and the system extensions. The policy comes from the settings of the installed
        profiles (-Settings), the bootstrap token and the enrollment from the identity facts (-Identity), and the macOS
        version from the device facts (-Device). All of it is one snapshot at collection.

        When a profile asks for FileVault and it is off, the finding names what stops it when the package shows that: an
        enrollment that is not user approved, or an account without a secure token. It then takes the place of the
        general finding, so one problem is not said twice. A token that is not known is never taken as missing.

        The Mac cannot show that Intune holds the recovery key: a profile that sets up the escrow says that the key is
        meant to be saved, no more. So no state here says "saved", and the page sends the reader to Intune's encryption
        report. A recovery key is never collected and never shown.

        FileVault and Protection each carry Rows for the page: Label, State (ok, warn, bad or neu), Text, Detail and
        Source. A value this module does not know is quoted in Text and marked neu, never taken as fine.
        Evidence: Read, Partial (some of the commands gave nothing: Reason names them) or NoEvidence.
    .OUTPUTS
        IntuneTroubleshooter.MacSecurity.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Session, $Settings, $Identity, $Device)
    $problems = New-Object 'System.Collections.Generic.List[object]'
    $findings = New-Object 'System.Collections.Generic.List[object]'
    $catalog = Get-ITFactCatalog -Name SecurityMac
    $payloads = Get-ITPropertyValue $catalog 'payloads'
    $labels = Get-ITPropertyValue $catalog 'policyLabels'
    $captured = $(if ($Session.CollectedAtUtc -is [datetime]) { $Session.CollectedAtUtc })
    $references = [ordered]@{}
    foreach ($property in (Get-ITPropertyValue $catalog 'references').PSObject.Properties) { $references[$property.Name] = [pscustomobject]@{ title = [string]$property.Value.title; url = [string]$property.Value.url } }
    $makeFinding = {
        param([string] $Name, [hashtable] $Values, [string] $Source, [string] $Excerpt, [string] $Subject)
        $words = Get-ITPropertyValue (Get-ITPropertyValue $catalog 'findings') $Name
        $put = { param([string] $Template) foreach ($key in $Values.Keys) { $Template = $Template.Replace("{$key}", [string]$Values[$key]) }; $Template }
        [pscustomobject]@{
            PSTypeName      = 'IntuneTroubleshooter.FactFinding'
            Id              = [string]$words.id
            Category        = [string]$words.category
            Title           = & $put ([string]$words.title)
            Severity        = [string]$words.severity
            Confidence      = [string]$words.confidence
            Summary         = & $put ([string]$words.summary)
            Cause           = $null
            Mark            = 'Documented'
            Recommendations = [string[]]@([string]$words.recommendation)
            References      = @(foreach ($name in @(Get-ITPropertyList $words 'references')) { if ($references.Contains([string]$name)) { $references[[string]$name] } })
            Evidence        = @([pscustomobject]@{ PSTypeName = 'IntuneTroubleshooter.Evidence'; SourceFile = $Source; Record = $null; Timestamp = $captured; TimeBasis = 'Utc'; EventId = $null; CorrelationId = $null; Excerpt = $Excerpt })
            Setting         = $null
            InstanceKey     = [string]$words.key
            Subject         = $Subject
            Problem         = New-ITFindingProblem ([string]$words.problem) ([string]$words.problems)
            ErrorCode       = $null
        }
    }
    $row = { param([string] $Id, [string] $Label, [string] $State, [string] $Text, [string] $Detail, [string] $Source) [pscustomobject]@{ Id = $Id; Label = $Label; State = $State; Text = $Text; Detail = $(if ($Detail) { $Detail }); Source = $(if ($Source) { $Source }) } }
    $missing = New-Object 'System.Collections.Generic.List[string]'
    $read = {
        param([string] $Path, [string] $Request)
        $got = Read-ITMacText -Session $Session -Path $Path -Request $Request
        if ($got.Error) { Add-ITFactProblem -List $problems -Area 'Security' -Source $got.Path -Message $got.Error; $missing.Add("$Request (could not be read)") }
        elseif (-not $got.Found) { $missing.Add($Request) }
        $got
    }
    # Text without any line gives '', never null: a cast of nothing to [string] is null, and the caller trims the result.
    $firstLine = { param([string] $Text) "$($Text -split "`r?`n" | Where-Object { $_.Trim() } | Select-Object -First 1)" }

    # ---- the policy: what the installed profiles ask for ----
    $settingsRead = $null -ne $Settings -and $Settings.Evidence -eq 'Read'
    # The settings are listed in the order of the catalog's labels (the one that turns the thing on first), then the rest.
    $labelOrder = @($labels.PSObject.Properties | ForEach-Object { $_.Name })
    $policyOf = {
        param([string[]] $Types, [string[]] $Only)
        @(if ($settingsRead) {
                foreach ($entry in @($Settings.Settings)) {
                    if ($Types -cnotcontains [string]$entry.PayloadType) { continue }
                    $leaf = ([string]$entry.Setting -split '\.')[-1]
                    if ($Only -and $Only -cnotcontains $leaf) { continue }
                    [pscustomobject]@{
                        # A setting whose name ends in a dot has an empty last part, which is no name to look up.
                        Setting = [string]$entry.Setting; Label = [string]$(if ($leaf) { Get-ITPropertyValue $labels $leaf }); Value = $entry.Value; ValueDisplay = [string]$entry.ValueDisplay; ValueCollected = [bool]$entry.ValueCollected
                        PayloadType = [string]$entry.PayloadType; Profile = [string]$entry.Profile
                        Order = $(if ($labelOrder -ccontains $leaf) { [array]::IndexOf($labelOrder, $leaf) } else { 999 })
                    }
                }
            }) | Sort-Object Order, Setting
    }
    $isTrue = { param($Value) $Value -is [bool] -and $Value -or [string]$Value -match '^(true|yes|on|1)$' }
    $filePolicy = @(@(& $policyOf @([string]$payloads.fileVault, [string]$payloads.escrow)) + @(& $policyOf @([string]$payloads.mcx) @('dontAllowFDEDisable')) | Sort-Object Order, Setting)
    $enableRow = @($filePolicy | Where-Object { $_.PayloadType -ceq [string]$payloads.fileVault -and $_.Setting -ceq 'Enable' -and (& $isTrue $_.Value) }) | Select-Object -First 1
    $deferRow = @($filePolicy | Where-Object { $_.PayloadType -ceq [string]$payloads.fileVault -and $_.Setting -ceq 'Defer' -and (& $isTrue $_.Value) }) | Select-Object -First 1
    # 'Defer' that is there without a value the package holds is not a profile without it.
    $deferUnknown = @($filePolicy | Where-Object { $_.PayloadType -ceq [string]$payloads.fileVault -and $_.Setting -ceq 'Defer' -and -not $_.ValueCollected }).Count -gt 0
    $setupRow = @($filePolicy | Where-Object { $_.PayloadType -ceq [string]$payloads.fileVault -and $_.Setting -ceq 'ForceEnableInSetupAssistant' -and (& $isTrue $_.Value) }) | Select-Object -First 1
    $escrowRow = @($filePolicy | Where-Object { $_.PayloadType -ceq [string]$payloads.escrow }) | Select-Object -First 1
    $asked = $(if (-not $settingsRead) { $null } else { $null -ne $enableRow })
    $escrowSetUp = $(if (-not $settingsRead) { $null } else { $null -ne $escrowRow })
    $profilesPath = "$($Session.MacPrefix)commands/profiles.json"

    # ---- FileVault: the status ----
    $statusRead = & $read 'commands/filevault-status.txt' 'fdesetup status'
    $state = 'NoEvidence'; $stateText = 'No evidence'; $statusLine = $null; $percent = $null; $statusSaysDeferred = $false
    if ($statusRead.Found -and -not $statusRead.Error) {
        $statusLine = (($statusRead.Text -split "`r?`n" | Where-Object { $_.Trim() }) -join ' ').Trim()
        if ($statusRead.Text -match 'Percent completed\s*=\s*(?<n>\d+(\.\d+)?)') {
            # A percentage is a number from 0 to 100. Anything else is said and not shown as one (a very long number is an error in Windows PowerShell 5.1 and "Infinity" in PowerShell 7).
            $done = [double]0
            if ([double]::TryParse($Matches['n'], [System.Globalization.NumberStyles]::AllowDecimalPoint, [cultureinfo]::InvariantCulture, [ref] $done) -and $done -ge 0 -and $done -le 100) { $percent = $done }
            else { Add-ITFactProblem -List $problems -Area 'Security' -Source $statusRead.Path -Message "fdesetup status gave the percentage '$(Format-ITFoundValue $Matches['n'] 40)', which is not a number from 0 to 100, so it is not shown." -Kind Unrecognised }
        }
        $statusSaysDeferred = $statusRead.Text -match 'Deferred enablement appears to be active'
        if ($statusRead.Text -match '(?m)^\s*Decryption in progress') { $state = 'Decrypting'; $stateText = 'Being decrypted' }
        elseif ($statusRead.Text -match '(?m)^\s*Encryption in progress') { $state = 'Encrypting'; $stateText = 'Being encrypted' }
        elseif ($statusRead.Text -match '(?m)^\s*FileVault is On\.') { $state = 'On'; $stateText = 'On' }
        elseif ($statusRead.Text -match '(?m)^\s*FileVault is Off\.') { $state = 'Off'; $stateText = 'Off' }
        else { $state = 'Unrecognised'; $stateText = "Status '$(Format-ITFoundValue $statusLine 80)'" }
    }
    $statusQuote = $(if ($statusLine) { "'$(Format-ITFoundValue $statusLine 160)'" } else { 'nothing' })

    # ---- FileVault: waiting for the user ----
    $deferRead = & $read 'commands/filevault-deferral.txt' 'fdesetup showdeferralinfo'
    $deferral = [pscustomobject]@{ Set = $null; Users = [string[]]@(); Source = $deferRead.Path }
    if ($deferRead.Found -and -not $deferRead.Error) {
        if ($deferRead.Text -match '(?m)^\s*Defer\s*=\s*(?<v>\d+)') {
            $deferral.Set = $Matches['v'] -ne '0'
            $block = [regex]::Match($deferRead.Text, 'Usernames\s*=\s*\((?<names>[^)]*)\)')
            if ($block.Success) { $deferral.Users = [string[]]@($block.Groups['names'].Value -split '[,\r\n]' | ForEach-Object { $_.Trim().Trim('"') } | Where-Object { $_ }) }
        }
        elseif ($deferRead.Text -match 'Not found') { $deferral.Set = $false }
    }
    $pending = $state -eq 'Off' -and ($deferral.Set -eq $true -or $statusSaysDeferred)

    # ---- FileVault: the recovery key and who can unlock ----
    $keyRead = & $read 'commands/filevault-has-key.txt' 'fdesetup haspersonalrecoverykey'
    $personalKey = $null
    if ($keyRead.Found -and -not $keyRead.Error) { $answer = (& $firstLine $keyRead.Text).Trim(); if ($answer -ceq 'true') { $personalKey = $true } elseif ($answer -ceq 'false') { $personalKey = $false } }
    $usersRead = & $read 'commands/filevault-users.txt' 'fdesetup list -extended'
    $unlockUsers = New-Object 'System.Collections.Generic.List[string]'
    $records = New-Object 'System.Collections.Generic.List[string]'
    if ($usersRead.Found -and -not $usersRead.Error) {
        foreach ($line in ($usersRead.Text -split "`r?`n")) {
            if ($line -notmatch '[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\s+(?<rest>.+)$') { continue }
            $rest = $Matches['rest'].Trim()
            if ($rest -match '^OS User\s+(?<name>.+)$') { $unlockUsers.Add($Matches['name'].Trim()) } else { $records.Add($rest) }
        }
    }
    $adminsRead = Read-ITMacText -Session $Session -Path 'commands/administrators.txt' -Request 'Members of the group admin'
    $tokens = New-Object 'System.Collections.Generic.List[object]'
    if ($adminsRead.Found -and -not $adminsRead.Error) {
        $name = $null
        foreach ($line in ($adminsRead.Text -split "`r?`n")) {
            if ($line -match '^name:\s*(?<name>.+)$') { $name = $Matches['name'].Trim(); continue }
            if ($name -and $line -match '^\s+secure token:.*Secure token is (?<v>ENABLED|DISABLED)') { $tokens.Add([pscustomobject]@{ User = $name; SecureToken = ($Matches['v'] -ceq 'ENABLED') }); $name = $null }
        }
    }
    # The account FileVault needs: the one macOS is set to ask, else the signed-in user. Its token is known from the signed-in user's own file, or when the account is an administrator.
    $consoleUser = [string](Get-ITPropertyValue $Session.MacCollection 'ConsoleUser')
    $userTokenRead = Read-ITMacText -Session $Session -Path 'commands/filevault-user-token.txt' -Request 'Secure token of the signed-in user'
    $userToken = [pscustomobject]@{ User = $null; SecureToken = $null; Raw = $null }
    if ($userTokenRead.Error) { Add-ITFactProblem -List $problems -Area 'Security' -Source $userTokenRead.Path -Message $userTokenRead.Error }
    elseif ($userTokenRead.Found) {
        if ($userTokenRead.Text -match '(?m)^name:[ \t]*(?<name>\S.*?)[ \t]*\r?$') { $userToken.User = $Matches['name'] }
        if ($userTokenRead.Text -match '(?m)^secure token:[ \t]*(?<raw>\S.*?)[ \t]*\r?$') { $userToken.Raw = $Matches['raw'] }
        if ($userToken.User -and $userToken.Raw -cmatch 'Secure token is (?<v>ENABLED|DISABLED)\b') { $userToken.SecureToken = $Matches['v'] -ceq 'ENABLED' }
        else { Add-ITFactProblem -List $problems -Area 'Security' -Source $userTokenRead.Path -Message "Whether the signed-in user has a secure token is not known: the file says '$(Format-ITFoundValue $userTokenRead.Text.Trim() 160)', which is not in a form this module reads." -Kind Unrecognised }
    }
    $accounts = @(foreach ($name in $(if ($deferral.Users.Count) { $deferral.Users } elseif ($consoleUser) { $consoleUser } elseif ($userToken.User) { $userToken.User })) {
            $has = $null; $from = $null; $said = $null
            if ($userToken.User -ceq $name) { $has = $userToken.SecureToken; $from = $userTokenRead.Path; $said = $userToken.Raw }
            if ($null -eq $has) { foreach ($token in $tokens) { if ($token.User -ceq $name) { $has = $token.SecureToken; $from = $adminsRead.Path; $said = "Secure token is $(if ($has) { 'ENABLED' } else { 'DISABLED' })"; break } } }
            [pscustomobject]@{ User = [string]$name; SecureToken = $has; Source = $from; Said = $said }
        })
    # Any account that has a token, or whose token is not known, may still turn FileVault on.
    $noToken = $accounts.Count -gt 0 -and @($accounts | Where-Object { $_.SecureToken -ne $false }).Count -eq 0
    $bootstrap = $(if ($null -ne $Identity) { Get-ITPropertyValue (Get-ITPropertyValue $Identity 'Enrollment') 'BootstrapToken' })
    $enrolled = $null -ne $Identity -and [string](Get-ITPropertyValue (Get-ITPropertyValue $Identity 'Enrollment') 'State') -eq 'Intune'

    $notApproved = $null -ne $Identity -and [string](Get-ITPropertyValue (Get-ITPropertyValue $Identity 'Enrollment') 'State') -in 'Intune', 'OtherProvider' -and (Get-ITPropertyValue (Get-ITPropertyValue $Identity 'Enrollment') 'UserApproved') -eq $false
    $through = $(if ($null -ne $Identity) { [string](Get-ITPropertyValue (Get-ITPropertyValue $Identity 'Enrollment') 'Through') })

    # ---- FileVault: what stops a profile from turning it on in Setup Assistant ----
    $setupStops = New-Object 'System.Collections.Generic.List[string]'
    $osVersion = $null
    if ($setupRow) {
        $osFact = $(if ($null -ne $Device) { Get-ITPropertyValue $Device 'OperatingSystem' })
        $osMajor = 0
        if ($null -ne $osFact -and $osFact.Status -eq 'Found' -and [string]$osFact.Value.Version -match '^(?<major>[0-9]+)' -and [int]::TryParse($Matches['major'], [System.Globalization.NumberStyles]::None, [cultureinfo]::InvariantCulture, [ref] $osMajor)) { $osVersion = [string]$osFact.Value.Version }
        # The version at collection: a Mac that runs an older one now ran an older one in Setup Assistant. The reverse is not known.
        if ($osVersion -and $osMajor -lt 14) { $setupStops.Add("macOS $osVersion is older than macOS 14, the first version that can do this") }
        if (-not $deferRow -and -not $deferUnknown) { $setupStops.Add("'Defer' is not enabled in the profile, which Microsoft names as required") }
    }

    # ---- FileVault: the rows of the page ----
    $askName = $(if ($enableRow) { $enableRow.Profile })
    $fileRows = New-Object 'System.Collections.Generic.List[object]'
    $stateMark = $(switch ($state) { 'On' { 'ok' } 'Encrypting' { 'ok' } 'Off' { if ($asked -eq $true) { if ($pending) { 'warn' } else { 'bad' } } else { 'neu' } } 'Decrypting' { if ($asked -eq $true) { 'bad' } else { 'neu' } } default { 'neu' } })
    $fileRows.Add((& $row 'state' 'FileVault' $stateMark $stateText $(if ($state -eq 'NoEvidence') { [string]$statusRead.Reason } else { "fdesetup status said $statusQuote$(if ($null -ne $percent) { ", $percent% done" })" }) $statusRead.Path))
    $fileRows.Add((& $row 'asked' 'Asked for by a profile' $(if ($asked -eq $true) { 'ok' } else { 'neu' }) $(if ($asked -eq $true) { 'Yes' } elseif ($asked -eq $false) { 'No' } else { 'Not known' }) $(
                if ($asked -eq $true) { "The profile '$askName' turns FileVault on$(if ($deferRow) { ', and lets macOS wait for the user to sign out or in' } else { ", without 'Defer', which Microsoft names as required for the setting to apply" })." }
                elseif ($asked -eq $false) { 'No installed profile turns FileVault on.' } else { 'The installed profiles were not read.' }) $(if ($settingsRead) { $profilesPath })))
    if ($state -eq 'Off' -or $state -eq 'Unrecognised') {
        $fileRows.Add((& $row 'waiting' 'Waiting for the user' $(if ($pending) { 'warn' } else { 'neu' }) $(if ($pending) { 'Yes' } elseif ($null -eq $deferral.Set) { 'Not known' } else { 'No' }) $(
                    if ($pending) { "macOS will ask $(if ($deferral.Users.Count) { $deferral.Users -join ', ' } else { 'the user' }) to turn FileVault on at sign-out or sign-in." }
                    elseif ($null -eq $deferral.Set) { 'fdesetup showdeferralinfo gave nothing this module reads.' } else { 'No deferred enablement is set.' }) $deferRead.Path))
    }
    if ($setupRow) {
        $byAde = $through -eq 'AutomatedDeviceEnrollment'
        $fileRows.Add((& $row 'setupAssistant' 'Turned on in Setup Assistant' $(if ($byAde -and $setupStops.Count) { 'warn' } else { 'neu' }) $(if ($setupStops.Count -or ($through -and -not $byAde)) { 'Asked for, but it cannot work on this Mac' } else { 'Asked for by a profile' }) $(
                    if ($through -and -not $byAde) { "The profile '$($setupRow.Profile)' asks for it. Apple allows it only on a Mac that enrolled through Automated Device Enrollment, and this one did not." }
                    elseif ($setupStops.Count) { "The profile '$($setupRow.Profile)' asks for it, but $($setupStops -join ', and ')." }
                    else { "The profile '$($setupRow.Profile)' asks for it. It also needs 'Await final configuration' in the enrollment profile, and the FileVault profile on the Mac before Setup Assistant ends; the package does not show whether both were so." }) $profilesPath))
    }
    $fileRows.Add((& $row 'key' 'Personal recovery key on the Mac' $(if ($personalKey -eq $true) { 'ok' } elseif ($personalKey -eq $false -and $state -eq 'On') { 'warn' } else { 'neu' }) $(if ($personalKey -eq $true) { 'There is one' } elseif ($personalKey -eq $false) { 'None' } else { 'Not known' }) $(
                if ($null -eq $personalKey) { $(if ($keyRead.Reason) { [string]$keyRead.Reason } else { 'fdesetup haspersonalrecoverykey gave no answer this module reads.' }) } else { 'The key itself is never collected.' }) $keyRead.Path))
    $fileRows.Add((& $row 'escrow' 'Saving the key to Intune' $(if ($escrowSetUp -eq $true) { 'ok' } else { 'neu' }) $(if ($escrowSetUp -eq $true) { 'Set up by a profile' } elseif ($escrowSetUp -eq $false) { 'Not set up' } else { 'Not known' }) $(
                if ($escrowSetUp -eq $true) { "The profile '$($escrowRow.Profile)' sets up the escrow of the recovery key. Whether Intune holds a key cannot be seen on the Mac: Intune's encryption report shows it." }
                elseif ($escrowSetUp -eq $false) { 'No installed profile sets up the escrow of the recovery key.' } else { 'The installed profiles were not read.' }) $(if ($settingsRead) { $profilesPath })))
    if ($usersRead.Found -and -not $usersRead.Error) {
        $fileRows.Add((& $row 'users' 'Users who can unlock the disk' 'neu' $(if ($unlockUsers.Count -eq 1) { '1 user' } else { "$($unlockUsers.Count) users" }) $(if ($unlockUsers.Count) { "$($unlockUsers -join ', ').$(if ($records.Count) { " Also listed: $(($records | Select-Object -Unique) -join ', ')." })" } elseif ($records.Count) { "Listed: $(($records | Select-Object -Unique) -join ', ')." } else { 'fdesetup list -extended names none.' }) $usersRead.Path))
    }
    if ($null -ne $bootstrap) {
        $supported = Get-ITPropertyValue $bootstrap 'Supported'; $escrowed = Get-ITPropertyValue $bootstrap 'Escrowed'
        $fileRows.Add((& $row 'bootstrap' 'Bootstrap token' $(if ($escrowed -eq $true) { 'ok' } elseif ($supported -eq $true -and $escrowed -eq $false) { 'warn' } else { 'neu' }) $(if ($escrowed -eq $true) { 'Saved with the management service' } elseif ($escrowed -eq $false) { 'Not saved' } else { 'Not known' }) $(
                    if ($supported -eq $true) { 'The management service supports the bootstrap token.' } elseif ($supported -eq $false) { 'The management service does not support the bootstrap token.' } else { 'profiles status -type bootstraptoken gave nothing this module reads.' }) "$($Session.MacPrefix)commands/bootstrap-token.txt"))
    }
    foreach ($account in $accounts) {
        $fileRows.Add((& $row 'userToken' "Secure token of $($account.User)" $(if ($account.SecureToken -eq $true) { 'ok' } elseif ($account.SecureToken -eq $false -and $asked -eq $true -and $state -eq 'Off') { 'bad' } else { 'neu' }) $(if ($account.SecureToken -eq $true) { 'Yes' } elseif ($account.SecureToken -eq $false) { 'No' } else { 'Not known' }) $(
                    if ($account.SecureToken -eq $true) { 'The account can turn FileVault on.' } elseif ($account.SecureToken -eq $false) { 'An account needs a secure token to turn FileVault on.' }
                    elseif ($account.Said) { "sysadminctl said '$(Format-ITFoundValue $account.Said 120)', which this module does not know." }
                    else { 'The package does not say. The collector asks it for administrators and, from version 0.1.7, for the signed-in user.' }) $account.Source))
    }
    if ($tokens.Count) {
        $with = @($tokens | Where-Object { $_.SecureToken } | ForEach-Object { $_.User })
        $fileRows.Add((& $row 'tokens' 'Administrators with a secure token' 'neu' "$($with.Count) of $($tokens.Count)" $(if ($with.Count) { "$($with -join ', '). Only an account with a secure token can unlock the disk or turn FileVault on." } else { 'No administrator has a secure token.' }) $adminsRead.Path))
    }

    # ---- FileVault: the findings ----
    if ($asked -eq $true -and $state -eq 'Off') {
        # What stops FileVault, when the package shows it, takes the place of the general finding. A Mac that is waiting has accepted the profile, so there the approval is not what stops it.
        $stopped = $false
        if ($notApproved -and -not $pending) {
            $stopped = $true
            $findings.Add((& $makeFinding 'notApproved' @{ profile = $askName; status = $statusQuote } "$($Session.MacPrefix)commands/profiles-status.txt" 'profiles status -type enrollment: MDM enrollment: Yes, without "(User Approved)"' 'FileVault'))
        }
        if ($noToken) {
            $stopped = $true
            $names = @($accounts | ForEach-Object { $_.User }) -join ', '
            $able = @($tokens | Where-Object { $_.SecureToken } | ForEach-Object { $_.User })
            $findings.Add((& $makeFinding 'noToken' @{
                        profile = $askName; status = $statusQuote; users = $names; whose = $(if ($accounts.Count -gt 1) { 'None of these accounts has' } else { 'This account does not have' })
                        able = $(if ($able.Count) { "Administrators with a secure token on this Mac: $($able -join ', ')." } elseif ($tokens.Count) { 'No administrator of this Mac has a secure token either.' } else { 'Whether an administrator of this Mac has one is not known.' })
                    } $accounts[0].Source "$($accounts[0].User): $($accounts[0].Said)" $names))
        }
        if ($stopped) { }
        elseif ($pending) { $findings.Add((& $makeFinding 'waiting' @{ profile = $askName; status = $statusQuote; users = $(if ($deferral.Users.Count) { $deferral.Users -join ', ' } else { 'the user' }) } $statusRead.Path "fdesetup status: $statusLine" 'FileVault')) }
        else { $findings.Add((& $makeFinding 'off' @{ profile = $askName; status = $statusQuote } $statusRead.Path "fdesetup status: $statusLine" 'FileVault')) }
    }
    # Only for a Mac enrolled through Automated Device Enrollment: on any other, Setup Assistant cannot do it whatever the profile says (the row says so).
    if ($asked -eq $true -and $state -eq 'Off' -and $through -eq 'AutomatedDeviceEnrollment' -and $setupStops.Count) {
        $findings.Add((& $makeFinding 'notInSetup' @{ profile = $setupRow.Profile; reasons = ($setupStops -join ', and ') } $profilesPath "ForceEnableInSetupAssistant: true; Defer: $(if ($deferRow) { 'true' } elseif ($deferUnknown) { 'not collected' } else { 'not enabled' })$(if ($osVersion) { "; macOS $osVersion" })" 'Setup Assistant'))
    }
    if ($state -eq 'On' -and $personalKey -eq $false) { $findings.Add((& $makeFinding 'noKey' @{} $keyRead.Path 'fdesetup haspersonalrecoverykey: false' 'FileVault')) }
    elseif ($state -eq 'On' -and $escrowSetUp -eq $false -and $enrolled) { $findings.Add((& $makeFinding 'noEscrow' @{} $profilesPath "fdesetup status: $statusLine. No payload of type $($payloads.escrow) is installed." 'FileVault')) }
    if ($null -ne $bootstrap -and (Get-ITPropertyValue $bootstrap 'Supported') -eq $true -and (Get-ITPropertyValue $bootstrap 'Escrowed') -eq $false) {
        $findings.Add((& $makeFinding 'bootstrap' @{} "$($Session.MacPrefix)commands/bootstrap-token.txt" 'Bootstrap Token supported on server: YES; escrowed to server: NO' 'Bootstrap token'))
    }

    # ---- protection ----
    $protectRead = & $read 'commands/protection.txt' 'System Integrity Protection, Gatekeeper, firewall, system extensions'
    $protect = Read-ITMacProtectionStatus -Text $(if ($protectRead.Found -and -not $protectRead.Error) { $protectRead.Text })
    if ($protect.Odd -gt 0) { Add-ITFactProblem -List $problems -Area 'Security' -Source $protectRead.Path -Message "$($protect.Odd) line(s) are not in a form this module reads (csrutil, spctl, socketfilterfw, systemextensionsctl)." -Kind Unrecognised }
    $protectPolicy = @(& $policyOf @([string]$payloads.firewall, [string]$payloads.gatekeeper))
    $firewallAsk = @($protectPolicy | Where-Object { $_.PayloadType -ceq [string]$payloads.firewall -and $_.Setting -ceq 'EnableFirewall' -and (& $isTrue $_.Value) }) | Select-Object -First 1
    $protectRows = New-Object 'System.Collections.Generic.List[object]'
    $say = {
        param($Part, [string] $Id, [string] $Label, [string] $OffMark, [string] $Detail)
        $mark = $(switch ($Part.State) { 'On' { 'ok' } 'Off' { $OffMark } default { 'neu' } })
        $text = $(switch ($Part.State) { 'On' { 'On' } 'Off' { 'Off' } 'Unrecognised' { "Status '$(Format-ITFoundValue $Part.Raw 80)'" } default { 'No evidence' } })
        & $row $Id $Label $mark $text $(if ($Part.State -eq 'Missing') { $(if ($protectRead.Reason) { [string]$protectRead.Reason } else { 'The output has no line about it.' }) } else { "$Detail$(if ($Part.Raw) { " It said '$(Format-ITFoundValue $Part.Raw 120)'" })".Trim() }) $protectRead.Path
    }
    $protectRows.Add((& $say $protect.Sip 'sip' 'System Integrity Protection' 'bad' 'csrutil status.'))
    $protectRows.Add((& $say $protect.Gatekeeper 'gatekeeper' 'Gatekeeper' 'warn' 'spctl --status.'))
    $protectRows.Add((& $say $protect.Firewall 'firewall' 'Firewall' $(if ($firewallAsk) { 'bad' } else { 'neu' }) $(if ($firewallAsk) { "The profile '$($firewallAsk.Profile)' turns it on." } elseif ($settingsRead) { $(if ($protect.Firewall.State -eq 'Off') { 'No installed profile turns it on, and macOS leaves it off until someone does.' } else { 'No installed profile turns it on.' }) } else { '' })))
    if ($protect.Sip.State -eq 'Off') { $findings.Add((& $makeFinding 'sipOff' @{ status = "'$(Format-ITFoundValue $protect.Sip.Raw 120)'" } $protectRead.Path $protect.Sip.Raw 'System Integrity Protection')) }
    if ($protect.Gatekeeper.State -eq 'Off') { $findings.Add((& $makeFinding 'gatekeeperOff' @{ status = "'$(Format-ITFoundValue $protect.Gatekeeper.Raw 120)'" } $protectRead.Path $protect.Gatekeeper.Raw 'Gatekeeper')) }
    if ($protect.Firewall.State -eq 'Off' -and $firewallAsk) { $findings.Add((& $makeFinding 'firewallOff' @{ profile = $firewallAsk.Profile; status = "'$(Format-ITFoundValue $protect.Firewall.Raw 120)'" } $protectRead.Path $protect.Firewall.Raw 'Firewall')) }

    # ---- the answers ----
    $fileAnswer = $(switch ($state) {
            'On' {
                "FileVault is on.$(if ($asked -eq $true) { " The profile '$askName' asks for it." } elseif ($asked -eq $false) { ' No installed profile asks for it.' })$(
                    if ($escrowSetUp -eq $true) { ' Saving the recovery key to Intune is set up; whether Intune holds a key shows only in Intune''s encryption report.' } elseif ($escrowSetUp -eq $false) { ' No profile sets up saving the recovery key to Intune.' })"
            }
            'Encrypting' { "The disk is being encrypted$(if ($null -ne $percent) { " ($percent% done)" }).$(if ($asked -eq $true) { " The profile '$askName' asks for FileVault." })" }
            'Decrypting' { "The disk is being decrypted.$(if ($asked -eq $true) { " The profile '$askName' asks for FileVault." })" }
            'Off' { $(if ($asked -eq $true) { $(if ($noToken) { "FileVault is off, although the profile '$askName' asks for it, and $(@($accounts | ForEach-Object { $_.User }) -join ', ') cannot turn it on without a secure token." } elseif ($notApproved -and -not $pending) { "FileVault is off, although the profile '$askName' asks for it, and the enrollment is not user approved, which macOS requires for it." } elseif ($pending) { "FileVault is off and waiting for the user: the profile '$askName' asks for it, and macOS will ask at sign-out or sign-in." } else { "FileVault is off, although the profile '$askName' asks for it." }) } elseif ($asked -eq $false) { 'FileVault is off, and no installed profile asks for it.' } else { 'FileVault is off.' }) }
            'Unrecognised' { "fdesetup status said $statusQuote, which this module does not know." }
            default { "Whether the disk is encrypted is not known: $(if ($statusRead.Reason) { [string]$statusRead.Reason } else { 'the package has no output of fdesetup status.' })" }
        })
    $off = @($protectRows | Where-Object { $_.State -in 'bad', 'warn' } | ForEach-Object { $_.Label })
    $known = @($protectRows | Where-Object { $_.Text -in 'On', 'Off' })
    $protectAnswer = $(if ($known.Count -eq 0) { "The package does not show the state of System Integrity Protection, Gatekeeper or the firewall$(if ($protectRead.Reason) { ": $($protectRead.Reason)" } else { '.' })" }
        elseif ($off.Count) { "$($off -join ' and ') $(if ($off.Count -eq 1) { 'is' } else { 'are' }) off." }
        else { "System Integrity Protection and Gatekeeper are on$(if ($protect.Firewall.State -eq 'On') { ', and so is the firewall' } elseif ($protect.Firewall.State -eq 'Off') { '. The firewall is off, and no installed profile turns it on' })." })
    $evidence = $(if ($state -eq 'NoEvidence' -and $known.Count -eq 0) { 'NoEvidence' } elseif ($missing.Count -gt 0) { 'Partial' } else { 'Read' })
    $reason = $(if ($evidence -ne 'Read') { "Not in the package: $(($missing | Select-Object -Unique) -join '; ')." })

    [pscustomobject]@{
        PSTypeName  = 'IntuneTroubleshooter.MacSecurity'
        Evidence    = $evidence
        Reason      = $reason
        CapturedUtc = $captured
        FileVault   = [pscustomobject]@{
            State = $state; Text = $stateText; Answer = $fileAnswer; Percent = $percent; Asked = $asked; Waiting = $pending; WaitingFor = [string[]]$deferral.Users
            PersonalKey = $personalKey; EscrowSetUp = $escrowSetUp; UnlockUsers = [string[]]$unlockUsers.ToArray(); SecureTokens = [object[]]$tokens.ToArray(); Accounts = [object[]]@($accounts | Select-Object User, SecureToken)
            Rows = [object[]]$fileRows.ToArray(); Policy = [object[]]$filePolicy; PolicySource = $(if ($settingsRead) { $profilesPath })
        }
        Protection  = [pscustomobject]@{
            Answer = $protectAnswer; Sip = $protect.Sip.State; Gatekeeper = $protect.Gatekeeper.State; Firewall = $protect.Firewall.State
            Rows = [object[]]$protectRows.ToArray(); Extensions = [object[]]$protect.Extensions; ExtensionCount = $protect.ExtensionCount; Policy = [object[]]$protectPolicy; Source = $protectRead.Path
        }
        References  = [pscustomobject]$references
        Findings    = $findings.ToArray()
        Problems    = $problems.ToArray()
    }
}
