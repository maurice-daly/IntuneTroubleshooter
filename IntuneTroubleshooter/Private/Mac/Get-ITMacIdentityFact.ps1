function ConvertTo-ITMacOpenSslTime {
    <#
    .SYNOPSIS
        A time as openssl writes it ('May  7 17:58:48 2026 GMT'), as UTC. Nothing when it is not in that form.
    #>
    [CmdletBinding()]
    param([AllowNull()][string] $Text)
    if (-not $Text) { return }
    $clean = ($Text.Trim() -replace '\s+', ' ')
    $parsed = [datetime]::MinValue
    $styles = [System.Globalization.DateTimeStyles]::AssumeUniversal -bor [System.Globalization.DateTimeStyles]::AdjustToUniversal
    if ([datetime]::TryParseExact($clean, "MMM d HH:mm:ss yyyy 'GMT'", [cultureinfo]::InvariantCulture, $styles, [ref] $parsed)) { return $parsed }
}

function Read-ITMacPlatformSsoStatus {
    <#
    .SYNOPSIS
        Reads the filtered output of "app-sso platform -s": for the device, the login and the user configuration, whether
        there is one, and the few values the collector keeps.
    .DESCRIPTION
        The output has three headings (Device Configuration, Login Configuration, User Configuration). Under each is
        "(null)" when there is none, or a list of names and values. The collector keeps a value only when its name is on
        its list; collector 0.1.0 also replaced the "(null)" line by "(line not collected)", so a package from it cannot
        show that a Mac is not registered. State of a section:
        - None: "(null)". Nothing is registered or configured.
        - Present: names and values. Values holds those that were kept.
        - NotCollected: every line was dropped by the collector.
        - Missing: the heading is not in the output.
        The names of the values are as seen on Macs and not documented; a caller quotes what it does not know.
    #>
    [CmdletBinding()]
    param([AllowNull()][string] $Text)
    $sections = [ordered]@{}
    foreach ($name in 'Device', 'Login', 'User') { $sections[$name] = [pscustomobject]@{ State = 'Missing'; Values = [ordered]@{}; Lines = 0; Dropped = 0 } }
    if (-not $Text) { return [pscustomobject]$sections }
    $current = $null
    foreach ($line in ($Text -split "`r?`n")) {
        if ($line -match '^\s*(?<name>Device|Login|User) Configuration:\s*$') { $current = $sections[$Matches['name']]; $current.State = 'Empty'; continue }
        if ($null -eq $current) { continue }
        $trimmed = $line.Trim()
        if (-not $trimmed -or $trimmed -match '^[{}\[\](),;]+$') { continue }
        $current.Lines++
        if ($trimmed -match '^\(?(null|nil|none)\)?$') { if ($current.State -eq 'Empty') { $current.State = 'None' }; continue }
        if ($trimmed -match '^\(line not collected') { $current.Dropped++; continue }
        if ($trimmed -match '^"?(?<key>[A-Za-z_][A-Za-z0-9_ .\-]*?)"?\s*(?::|=)\s*(?<value>.*?)[,;]?$') {
            $current.State = 'Present'
            # The name is taken before the next -match, which replaces $Matches.
            $key = [string]$Matches['key']
            $value = $Matches['value'].Trim()
            if ($value -match '^"(?<inner>.*)"$') { $value = $Matches['inner'] }
            if (-not $current.Values.Contains($key)) { $current.Values[$key] = $value }
        }
        else { $current.State = 'Present' }
    }
    foreach ($name in 'Device', 'Login', 'User') {
        $section = $sections[$name]
        if ($section.State -eq 'Empty') { $section.State = $(if ($section.Dropped -gt 0) { 'NotCollected' } else { 'None' }) }
    }
    [pscustomobject]$sections
}

function Get-ITMacCertificateFact {
    <#
    .SYNOPSIS
        The certificates a Mac uses for Intune, in the shape of the Windows certificate facts
        (Facts.LocalIdentity.Certificates), from the collector's list of the System keychain (commands/certificates.txt).
    .DESCRIPTION
        The collector writes only the issuer and the two dates of each certificate, because a subject can name a person
        or a device. So Intune's certificates are told by their issuer (IdentityMac.json, certificates.issuers: seen on
        Macs, not documented by Microsoft). When several certificates have one issuer, the one that is valid longest is
        shown, as a renewal can leave the old one behind. State is Valid, ExpiresSoon, Expired, NotYetValid or NotKnown,
        against the time of the collection.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Session, [Parameter(Mandatory)] $Catalog, [Parameter(Mandatory)][AllowEmptyCollection()] $Problems)
    $settings = Get-ITPropertyValue $Catalog 'certificates'
    $captured = $(if ($Session.CollectedAtUtc -is [datetime]) { $Session.CollectedAtUtc })
    $read = Read-ITMacText -Session $Session -Path 'commands/certificates.txt' -Request 'Certificates in the System keychain: issuer and dates'
    $result = [pscustomobject]@{
        Evidence = 'Read'; Reason = $null; Source = $read.Path; CapturedUtc = $captured
        Management = [object[]]@(); ManagementDetail = $null; Stores = [object[]]@(); SoonDays = [int](Get-ITPropertyValue $settings 'expiresSoonDays')
    }
    if ($read.Error) { Add-ITFactProblem -List $Problems -Area 'LocalIdentity' -Source $read.Path -Message $read.Error; $result.Evidence = 'NoEvidence'; $result.Reason = "The list of certificates could not be read: $($read.Error)"; return $result }
    if (-not $read.Found) { $result.Evidence = 'NoEvidence'; $result.Reason = [string]$read.Reason; return $result }
    $list = New-Object 'System.Collections.Generic.List[object]'
    $current = $null
    $odd = 0
    foreach ($line in ($read.Text -split "`r?`n")) {
        if ($line -match '^certificate \d+\s*$') { $current = [pscustomobject]@{ Issuer = $null; NotBeforeUtc = $null; NotAfterUtc = $null }; $list.Add($current); continue }
        if ($null -eq $current -or -not $line.Trim()) { continue }
        if ($line -match '^issuer\s*=\s*(?<issuer>.+)$') { if ($Matches['issuer'] -match 'CN\s*=\s*(?<cn>[^/,]+)') { $current.Issuer = $Matches['cn'].Trim() } else { $current.Issuer = $Matches['issuer'].Trim() } }
        elseif ($line -match '^notBefore\s*=\s*(?<time>.+)$') { $current.NotBeforeUtc = ConvertTo-ITMacOpenSslTime $Matches['time']; if ($null -eq $current.NotBeforeUtc) { $odd++ } }
        elseif ($line -match '^notAfter\s*=\s*(?<time>.+)$') { $current.NotAfterUtc = ConvertTo-ITMacOpenSslTime $Matches['time']; if ($null -eq $current.NotAfterUtc) { $odd++ } }
        else { $odd++ }
    }
    if ($odd -gt 0) { Add-ITFactProblem -List $Problems -Area 'LocalIdentity' -Source $read.Path -Message "$odd line(s) of the list of certificates are not in the form this module reads (issuer=, notBefore=, notAfter= as openssl writes them)." -Kind Unrecognised }
    if ($list.Count -eq 0) { $result.Evidence = 'NoEvidence'; $result.Reason = 'The list of certificates in the System keychain is empty, or not in the form this module reads.'; return $result }
    $rows = foreach ($known in @(Get-ITPropertyList $settings 'issuers')) {
        $found = @($list | Where-Object { $_.Issuer -ceq [string]$known.issuer } | Sort-Object -Property @{ Expression = { if ($_.NotAfterUtc -is [datetime]) { $_.NotAfterUtc } else { [datetime]::MinValue } } } -Descending)
        if ($found.Count -eq 0) { continue }
        $row = [pscustomobject]@{
            Provider = [string]$known.provider; Label = [string]$known.label; Issuer = [string]$known.issuer
            Detail = "Issued by $($known.issuer)$(if ($found.Count -gt 1) { ". $($found.Count) certificates have this issuer; the one that is valid longest is shown" })"
            State = 'NotKnown'; NotBeforeUtc = $found[0].NotBeforeUtc; NotAfterUtc = $found[0].NotAfterUtc; DaysLeft = $null
        }
        if ($row.NotAfterUtc -is [datetime] -and $captured -is [datetime]) {
            $row.DaysLeft = [int][math]::Floor(($row.NotAfterUtc - $captured).TotalDays)
            $row.State = $(if ($row.NotAfterUtc -lt $captured) { 'Expired' } elseif ($row.NotBeforeUtc -is [datetime] -and $row.NotBeforeUtc -gt $captured) { 'NotYetValid' } elseif ($row.DaysLeft -lt $result.SoonDays) { 'ExpiresSoon' } else { 'Valid' })
        }
        $row
    }
    $result.Management = [object[]]@($rows)
    if ($result.Management.Count -eq 0) { $result.ManagementDetail = "No certificate in the System keychain is from an issuer this module knows as Intune's ($((@(Get-ITPropertyList $settings 'issuers' | ForEach-Object { $_.issuer })) -join ', '))." }
    $expired = $(if ($captured -is [datetime]) { @($list | Where-Object { $_.NotAfterUtc -is [datetime] -and $_.NotAfterUtc -lt $captured }).Count })
    $result.Stores = [object[]]@([pscustomobject]@{ Id = 'System'; Label = 'System keychain'; Count = $list.Count; Expired = $expired; Truncated = ($list.Count -ge 100); Error = $null })
    $result
}

function Get-ITMacCompanyPortalLog {
    <#
    .SYNOPSIS
        Reads from Company Portal's own log what Company Portal found each time it ran: the Platform SSO registration
        status, and whether a Platform SSO policy is assigned to the user.
    .DESCRIPTION
        macOS says what is on the Mac now ("app-sso platform -s", the installed profiles). It cannot say what Intune
        means the Mac to have, nor what was there before. Company Portal's log can: it writes a line with the
        registration status at each start, and a line when the user has a Platform SSO policy. Three kinds of line are
        read, each with the time at its start (UTC, as seen: the last line of a file is one hour behind the file's
        local time in summer):
        - "Platform SSO Registration status - <value>"
        - "User is assigned Platform SSO policy"
        - "Main registration policy: <value>", which is kept and shown, not judged
        A fourth kind is an error of enrolling: Company Portal could not delete an item of an earlier enrollment from the
        keychain (error -25244). Keychain counts the items, with the first and last time. Microsoft shows these lines in a
        log of 2018, with a level and not a bar after the time, so both forms are read; no log of today with one was
        available (Unverified).
        The wording is not documented by Microsoft, so what is made from it is marked as probable. A status that the
        catalog does not list is quoted and counted as Unrecognised, never as registered. Evidence:
        - Read: at least one file was read. Status and Policy are null when the files have no such line.
        - NotAsked: the package has no such log and its record has no item for it (a collector before 0.1.2).
        - NoEvidence: the collector asked and got none; Reason says why in its words.
        - Unreadable: files are there and none could be read.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Session, [Parameter(Mandatory)] $Catalog, [Parameter(Mandatory)][AllowEmptyCollection()] $Problems)
    $words = Get-ITPropertyValue $Catalog 'companyPortalLog'
    $folder = [string]$words.folder
    $result = [pscustomobject]@{
        Evidence = 'NotAsked'; Reason = $null; Source = $null; Files = 0; LastWrittenUtc = $null
        Status = $null; LastRegistered = $null; Policy = $null; Keychain = $null; History = @(); Unrecognised = 0; Note = [string]$words.note
    }
    $paths = @($Session.MacFiles.Keys | Where-Object { ([string]$_).StartsWith($folder, [System.StringComparison]::Ordinal) -and ([string]$_).EndsWith('.log', [System.StringComparison]::OrdinalIgnoreCase) } | Sort-Object)
    if ($paths.Count -eq 0) {
        $item = @($Session.MacCollection.Items | Where-Object { $_.Request -ceq [string]$words.request }) | Select-Object -First 1
        if ($item) { $result.Evidence = 'NoEvidence'; $result.Reason = "The collector did not write Company Portal's log ($($item.Outcome)): $($item.Reason)" }
        return $result
    }
    $culture = [cultureinfo]::InvariantCulture
    $styles = [System.Globalization.DateTimeStyles]::AssumeUniversal -bor [System.Globalization.DateTimeStyles]::AdjustToUniversal
    $time = { param([string] $Value) $at = [datetime]::MinValue; if ([datetime]::TryParseExact($Value, 'yyyy-MM-dd HH:mm:ss', $culture, $styles, [ref] $at)) { $at } }
    $assignedText = [regex]::Escape([string]$words.policyAssigned)
    $pattern = [regex]::new("(?m)^(?<t>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})[.:]?\d* \|[^\r\n]*?(?:Platform SSO Registration status - (?<status>[A-Za-z0-9_]+)|(?<assigned>$assignedText)|Main registration policy: (?<main>[A-Za-z0-9_]+))")
    $keychain = [regex]::new("(?m)^(?<t>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})[.:]?\d* (?:\||[A-Z]+ )[^\r\n]*?$([regex]::Escape([string]$words.keychainStart))'(?<item>[A-Za-z0-9._-]{1,120})'[^\r\n]*?$([regex]::Escape([string]$words.keychainEnd))\b")
    $stamp = [regex]::new('(?m)^(?<t>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})[.:]?\d* (?:\||[A-Z]+ )', [System.Text.RegularExpressions.RegexOptions]::RightToLeft)
    $events = New-Object 'System.Collections.Generic.List[object]'
    $read = 0; $last = $null; $order = 0
    foreach ($path in $paths) {
        $display = "$($Session.MacPrefix)$path"
        try { $text = [string](Read-ITPackageText -Listing $Session.Listing -File $Session.MacFiles[$path] -MaxBytes 16MB) }
        catch { Add-ITFactProblem -List $Problems -Area 'Identity' -Source $display -Message (Format-ITFoundValue $_.Exception.GetBaseException().Message 300); continue }
        $read++
        $end = $stamp.Match($text)
        if ($end.Success) { $at = & $time $end.Groups['t'].Value; if ($at -and ($null -eq $last -or $at -gt $last)) { $last = $at } }
        foreach ($match in $pattern.Matches($text)) {
            $at = & $time $match.Groups['t'].Value
            if (-not $at) { continue }
            $kind = $(if ($match.Groups['status'].Success) { 'Status' } elseif ($match.Groups['assigned'].Success) { 'Assigned' } else { 'Main' })
            $value = $(if ($kind -eq 'Status') { $match.Groups['status'].Value } elseif ($kind -eq 'Main') { $match.Groups['main'].Value })
            $events.Add([pscustomobject]@{ AtUtc = $at; Order = ($order++); Kind = $kind; Value = $value })
        }
        foreach ($match in $keychain.Matches($text)) {
            $at = & $time $match.Groups['t'].Value
            if ($at) { $events.Add([pscustomobject]@{ AtUtc = $at; Order = ($order++); Kind = 'Keychain'; Value = $match.Groups['item'].Value }) }
        }
    }
    $result.Files = $read
    $result.Source = "$($Session.MacPrefix)$folder ($read of $($paths.Count) file(s))"
    if ($read -eq 0) { $result.Evidence = 'Unreadable'; $result.Reason = "None of the $($paths.Count) file(s) of Company Portal's log could be read."; return $result }
    $result.Evidence = 'Read'
    $result.LastWrittenUtc = $last
    $sorted = @($events | Sort-Object AtUtc, Order)
    # The status, as runs of the same value in time order: when it changed is what a reader needs.
    $map = Get-ITPropertyValue $words 'statuses'
    $texts = Get-ITPropertyValue $words 'stateTexts'
    $runs = New-Object 'System.Collections.Generic.List[object]'
    foreach ($entry in @($sorted | Where-Object { $_.Kind -eq 'Status' })) {
        $run = $(if ($runs.Count -gt 0) { $runs[$runs.Count - 1] })
        if ($null -ne $run -and $run.Value -ceq $entry.Value) { $run.LastUtc = $entry.AtUtc; $run.Count++; continue }
        $state = [string](Get-ITPropertyValue $map $entry.Value)
        if (-not $state) { $state = 'Unrecognised' }
        $label = $(if ($state -eq 'Unrecognised') { "Status '$(Format-ITFoundValue $entry.Value 80)'" } else { [string](Get-ITPropertyValue $texts $state) })
        $runs.Add([pscustomobject]@{ State = $state; Value = $entry.Value; Text = $label; FirstUtc = $entry.AtUtc; LastUtc = $entry.AtUtc; Count = 1 })
    }
    $result.History = [object[]]$runs.ToArray()
    $result.Unrecognised = @($runs | Where-Object { $_.State -eq 'Unrecognised' }).Count
    if ($runs.Count -gt 0) {
        $result.Status = $runs[$runs.Count - 1]
        $result.LastRegistered = @($runs | Where-Object { $_.State -eq 'Registered' }) | Select-Object -Last 1
    }
    # Company Portal can log one failure twice, as information and as an error, so the items are counted and not the lines.
    $left = @($sorted | Where-Object { $_.Kind -eq 'Keychain' })
    if ($left.Count -gt 0) { $result.Keychain = [pscustomobject]@{ Code = '-25244'; Items = [string[]]@($left | ForEach-Object { $_.Value } | Select-Object -Unique); FirstUtc = $left[0].AtUtc; LastUtc = $left[$left.Count - 1].AtUtc } }
    $assigned = @($sorted | Where-Object { $_.Kind -eq 'Assigned' })
    $main = @($sorted | Where-Object { $_.Kind -eq 'Main' }) | Select-Object -Last 1
    if ($assigned.Count -gt 0 -or $main) {
        $lastAssigned = $(if ($assigned.Count -gt 0) { $assigned[$assigned.Count - 1].AtUtc })
        # "Now, as far as the log goes": said since the status last changed, so it belongs to the state the log ends in.
        $current = $null -ne $lastAssigned -and ($null -eq $result.Status -or $lastAssigned -ge $result.Status.FirstUtc)
        $result.Policy = [pscustomobject]@{
            Assigned = ($assigned.Count -gt 0); Current = $current; Line = [string]$words.policyAssigned
            FirstUtc = $(if ($assigned.Count -gt 0) { $assigned[0].AtUtc }); LastUtc = $lastAssigned; Count = $assigned.Count
            Main = $(if ($main) { $main.Value }); MainUtc = $(if ($main) { $main.AtUtc })
        }
    }
    $result
}

function Get-ITMacIdentityFact {
    <#
    .SYNOPSIS
        Enrollment, Platform SSO and Intune's certificates on a Mac: Identity in the shape the report's Identity page
        reads, and LocalIdentity with the certificates.
    .DESCRIPTION
        Enrollment is the Management fact of the device (profiles status -type enrollment), the bootstrap token, and what
        macOS holds about Apple's enrollment record for the Mac (Get-ITMacAppleRecord).
        Platform SSO is put together from four sources, each named in the result:
        - the installed profiles (Facts.Settings): payloads of type com.apple.extensiblesso that name Microsoft's
          extension, and whether they ask for Platform SSO (an authentication method);
        - "app-sso platform -s", as the signed-in user and as root (Read-ITMacPlatformSsoStatus). The user's output is
          used first, as root may not see the user's part;
        - the Company Portal version (commands/apps.txt), against the lowest one Microsoft names;
        - the macOS version, which decides which authentication method setting counts.
        Device and user registration are Registered, NotRegistered, Present (a configuration is there and the output
        does not say whether registration finished), NotCollected or NoEvidence. A Mac that no profile asks to use
        Platform SSO gets no finding for not being registered.

        Findings (IdentityMac.json): not enrolled (with keychain error -25244 as the probable cause when Company Portal's log
        has it), enrollment not user approved, enrolled in Intune through Automated Device
        Enrollment while macOS holds that Apple has no record for the Mac, Platform SSO asked for and not registered, more than one profile for Microsoft's extension, a Platform SSO profile without a required setting,
        passcode settings stricter than Microsoft Entra ID's with the Password method (Get-ITMacPasswordPolicyCheck), a
        registration in Setup Assistant that was asked for and not done (Get-ITMacSsoDuringSetup), sign-in addresses macOS did
        not approve for the single sign-on extension (Get-ITMacAssociatedDomain),
        Company Portal missing or too old, and a certificate for Intune that has expired. SsoErrors holds the errors of
        single sign-on from the logs, with findings of their own (Get-ITMacSsoError).
    .OUTPUTS
        An object with Identity and LocalIdentity.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Session, [AllowNull()] $Device, [AllowNull()] $Settings)
    $problems = New-Object 'System.Collections.Generic.List[object]'
    $localProblems = New-Object 'System.Collections.Generic.List[object]'
    $findings = New-Object 'System.Collections.Generic.List[object]'
    $localFindings = New-Object 'System.Collections.Generic.List[object]'
    $catalog = Get-ITFactCatalog -Name IdentityMac
    $known = Get-ITPropertyValue $catalog 'platformSso'
    $captured = $(if ($Session.CollectedAtUtc -is [datetime]) { $Session.CollectedAtUtc })
    $culture = [cultureinfo]::InvariantCulture
    $references = [ordered]@{}
    foreach ($property in (Get-ITPropertyValue $catalog 'references').PSObject.Properties) { $references[$property.Name] = [pscustomobject]@{ title = [string]$property.Value.title; url = [string]$property.Value.url } }
    $makeFinding = {
        param([string] $Name, [hashtable] $Fill, [string] $Source, [string] $Excerpt, [string] $Subject)
        $words = Get-ITPropertyValue (Get-ITPropertyValue $catalog 'findings') $Name
        $put = { param([string] $Template) foreach ($key in $Fill.Keys) { $Template = $Template.Replace("{$key}", [string]$Fill[$key]) }; $Template }
        [pscustomobject]@{
            PSTypeName      = 'IntuneTroubleshooter.FactFinding'
            Id              = & $put ([string]$words.id)
            Category        = [string]$words.category
            Title           = & $put ([string]$words.title)
            Severity        = [string]$words.severity
            Confidence      = [string]$words.confidence
            Summary         = & $put ([string]$words.summary)
            Cause           = $(if (Get-ITPropertyValue $words 'cause') { [string]$words.cause })
            CauseConfidence = $(if (Get-ITPropertyValue $words 'cause') { [string]$words.causeConfidence })
            Mark            = 'Documented'
            Recommendations = [string[]]@(Get-ITPropertyList $words 'recommendation')
            References      = @(foreach ($name in @(Get-ITPropertyList $words 'references')) { if ($references.Contains([string]$name)) { $references[[string]$name] } })
            Evidence        = @([pscustomobject]@{ PSTypeName = 'IntuneTroubleshooter.Evidence'; SourceFile = $Source; Record = $null; Timestamp = $captured; TimeBasis = 'Utc'; EventId = $null; CorrelationId = $null; Excerpt = $Excerpt })
            Setting         = $null
            InstanceKey     = $(if ($Fill.ContainsKey('key')) { [string]$Fill['key'] } else { [string]$words.key })
            Subject         = $Subject
            Problem         = New-ITFindingProblem ([string]$words.problem) ([string]$words.problems)
            ErrorCode       = $null
        }
    }

    # ---- enrollment ----
    $management = $(if ($null -ne $Device) { Get-ITPropertyValue $Device 'Management' })
    $enrolledFact = $(if ($null -ne $Device) { Get-ITPropertyValue $Device 'Enrolled' })
    $value = $(if ($null -ne $management -and $management.Status -eq 'Found') { $management.Value })
    $enrolledUtc = $(if ($null -ne $enrolledFact -and $enrolledFact.Status -eq 'Found' -and $enrolledFact.Value -is [datetime]) { $enrolledFact.Value })
    $statusPath = "$($Session.MacPrefix)commands/profiles-status.txt"
    $token = [pscustomobject]@{ Supported = $null; Escrowed = $null; Source = $null }
    $tokenRead = Read-ITMacText -Session $Session -Path 'commands/bootstrap-token.txt' -Request 'profiles status -type bootstraptoken'
    if ($tokenRead.Found -and -not $tokenRead.Error) {
        $token.Source = $tokenRead.Path
        if ($tokenRead.Text -match '(?im)Bootstrap Token supported on server:\s*(?<v>YES|NO)\b') { $token.Supported = ($Matches['v'] -eq 'YES') }
        if ($tokenRead.Text -match '(?im)Bootstrap Token escrowed to server:\s*(?<v>YES|NO)\b') { $token.Escrowed = ($Matches['v'] -eq 'YES') }
    }
    $enrollment = [pscustomobject]@{
        State = 'Unknown'; EnrolledUtc = $enrolledUtc; Through = $null; ThroughText = $null; UserApproved = $null; Server = $null; Providers = [string[]]@()
        Detail = $(if ($null -ne $management) { [string]$management.Detail } else { 'The device facts were not made, so the enrollment is not known.' }); BootstrapToken = $token
        AppleRecord = (Get-ITMacAppleRecord -Session $Session -Problems $problems); Source = $statusPath
    }
    if ($null -ne $value) {
        $enrollment.Through = $value.Through; $enrollment.ThroughText = $value.ThroughText; $enrollment.UserApproved = $value.UserApproved; $enrollment.Server = $value.Server
        $enrollment.State = $(if ($value.Enrolled -ne $true) { 'None' } elseif ($value.Intune -eq $true) { 'Intune' } else { 'OtherProvider' })
        $enrollment.Detail = [string]$value.Text
        if ($enrollment.State -eq 'OtherProvider') { $enrollment.Providers = [string[]]@($(if ($value.Server) { ([string]$value.Server) -replace '^[a-z]+://', '' } else { 'server not recorded' })) }
    }
    $addresses = @()
    if ($null -ne $value -and $value.Enrolled -eq $true) {
        $addresses = @([pscustomobject]@{
                Id = 'server'; Label = 'MDM server'; Field = 'MDM server'; Use = 'Where the Mac checks in for management'
                Expected = [string](Get-ITPropertyValue (Get-ITPropertyValue $catalog 'enrollment') 'expected'); Found = $value.Server
                State = $(if (-not $value.Server) { 'NotListed' } elseif ($value.Intune -eq $true) { 'Match' } else { 'Different' })
                Why = $(if (-not $value.Server) { 'The output names no server.' } elseif ($value.Intune -ne $true) { 'Another service manages this Mac. That can be intended.' }); Cloud = $null; Reference = 'enroll'
            })
    }
    # What Company Portal's log says: about the enrollment here, and about Platform SSO below.
    $portalLog = Get-ITMacCompanyPortalLog -Session $Session -Catalog $catalog -Problems $problems
    $stampText = { param($At) if ($At -is [datetime]) { $At.ToString('yyyy-MM-dd HH:mm:ss', $culture) } else { 'a time not recorded' } }
    if ($enrollment.State -eq 'None' -and $null -ne $portalLog.Keychain) {
        $left = $portalLog.Keychain
        $made = & $makeFinding 'notEnrolledKeychain' @{ items = "$($left.Items.Count) item$(if ($left.Items.Count -ne 1) { 's' })"; last = (& $stampText $left.LastUtc) } $statusPath 'profiles status -type enrollment: MDM enrollment: No' 'Enrollment'
        $made.Evidence = @(@($made.Evidence) + @([pscustomobject]@{ PSTypeName = 'IntuneTroubleshooter.Evidence'; SourceFile = 'logs/company-portal'; Record = $null; Timestamp = $left.LastUtc; TimeBasis = 'Utc'; EventId = $null; CorrelationId = $null; Excerpt = "failed to delete workplace join item from keychain, error code $($left.Code): $($left.Items -join ', ')" }))
        $findings.Add($made)
    }
    elseif ($enrollment.State -eq 'None') { $findings.Add((& $makeFinding 'notEnrolled' @{} $statusPath 'profiles status -type enrollment: MDM enrollment: No' 'Enrollment')) }
    elseif ($enrollment.State -ne 'Unknown' -and $value.UserApproved -eq $false) { $findings.Add((& $makeFinding 'notApproved' @{} $statusPath 'profiles status -type enrollment: MDM enrollment: Yes, without "(User Approved)"' 'Enrollment')) }

    # Enrolled with Apple's record, and the record is not there now. It says nothing against the enrollment itself.
    $record = $enrollment.AppleRecord
    if ($enrollment.State -eq 'Intune' -and $enrollment.Through -eq 'AutomatedDeviceEnrollment' -and $record.State -eq 'NoRecord') {
        $record.Unexpected = $true
        $noted = $(if ($null -ne $record.NotedUtc) { " A file macOS keeps about it, .cloudConfigNoActivationRecord, is dated $($record.NotedUtc.ToString('yyyy-MM-dd HH:mm:ss', $culture)) UTC, which may be when macOS noted it." })
        $findings.Add((& $makeFinding 'appleRecord' @{ answer = $record.Answer; noted = $noted } $record.Source "profiles show -type enrollment -cached: $($record.Answer)" 'Enrollment'))
    }

    # ---- Platform SSO: the profiles ----
    $extensionId = [string]$known.extensionIdentifier
    $teamId = [string]$known.teamIdentifier
    $osMajor = $null
    $osFact = $(if ($null -ne $Device) { Get-ITPropertyValue $Device 'OperatingSystem' })
    if ($null -ne $osFact -and $osFact.Status -eq 'Found') {
        # TryParse, not a cast: digits that [int] cannot hold, or that are not 0 to 9, must not end the identity facts.
        $major = 0
        if ([string]$osFact.Value.Version -match '^(?<major>\d+)' -and [int]::TryParse($Matches['major'], [System.Globalization.NumberStyles]::None, $culture, [ref] $major)) { $osMajor = $major }
        else { Add-ITFactProblem -List $problems -Area 'Identity' -Source ([string]$osFact.Source) -Message "The macOS version '$(Format-ITFoundValue $osFact.Value.Version 60)' does not start with a number this module reads, so which authentication method setting of Platform SSO counts on this Mac is not checked." -Kind Unrecognised }
    }
    $settingsRead = $null -ne $Settings -and [string](Get-ITPropertyValue $Settings 'Evidence') -eq 'Read'
    $ssoProfiles = New-Object 'System.Collections.Generic.List[object]'
    if ($settingsRead) {
        $byPayload = [ordered]@{}
        foreach ($row in @(Get-ITPropertyList $Settings 'Settings')) {
            if ([string]$row.PayloadType -cne [string]$known.payloadType) { continue }
            $key = "$($row.Scope)|$($row.UserName)|$($row.ProfileIdentifier)|$($row.ProfileUuid)|$($row.PayloadIdentifier)|$($row.PayloadUuid)"
            if (-not $byPayload.Contains($key)) { $byPayload[$key] = New-Object 'System.Collections.Generic.List[object]' }
            $byPayload[$key].Add($row)
        }
        foreach ($key in $byPayload.Keys) {
            $rows = $byPayload[$key]
            $get = { param([string] $Name) $hit = $rows | Where-Object { $_.Setting -ceq $Name } | Select-Object -First 1; if ($null -ne $hit -and $hit.ValueCollected) { [string]$hit.ValueDisplay } }
            $has = { param([string] $Name) @($rows | Where-Object { $_.Setting -ceq $Name -or ([string]$_.Setting).StartsWith("$Name.", [System.StringComparison]::Ordinal) }).Count -gt 0 }
            $extension = & $get 'ExtensionIdentifier'
            $team = & $get 'TeamIdentifier'
            $type = & $get 'Type'
            $method = & $get 'PlatformSSO.AuthenticationMethod'
            $oldMethod = & $get 'AuthenticationMethod'
            $shared = $rows | Where-Object { $_.Setting -ceq 'PlatformSSO.UseSharedDeviceKeys' } | Select-Object -First 1
            $duringSetup = $rows | Where-Object { $_.Setting -ceq 'PlatformSSO.EnableRegistrationDuringSetup' } | Select-Object -First 1
            $firstUser = $rows | Where-Object { $_.Setting -ceq 'PlatformSSO.EnableCreateFirstUserDuringSetup' } | Select-Object -First 1
            $microsoft = ($extension -ceq $extensionId) -or ($team -ceq $teamId)
            $asks = $microsoft -and ((& $has 'PlatformSSO') -or (& $has 'AuthenticationMethod'))
            $faults = New-Object 'System.Collections.Generic.List[string]'
            if ($asks) {
                if ($extension -and $extension -cne $extensionId) { $faults.Add("Extension Identifier is '$(Format-ITFoundValue $extension 80)', not $extensionId.") }
                if (-not (& $has 'ExtensionIdentifier')) { $faults.Add('Extension Identifier is not set.') }
                if ($team -and $team -cne $teamId) { $faults.Add("Team Identifier is '$(Format-ITFoundValue $team 40)', not $teamId.") }
                if (-not (& $has 'TeamIdentifier')) { $faults.Add('Team Identifier is not set.') }
                if ($type -and $type -cne [string]$known.type) { $faults.Add("Type is '$(Format-ITFoundValue $type 40)', not $($known.type).") }
                if (-not (& $has 'RegistrationToken')) { $faults.Add('Registration Token is not set.') }
                if (-not (& $has 'URLs')) { $faults.Add('URLs is not set.') }
                if ($null -ne $duringSetup -and $duringSetup.Value -eq $true -and -not ($null -ne $shared -and $shared.Value -eq $true)) { $faults.Add('Platform SSO > Enable Registration During Setup is on, and Use Shared Device Keys is not, which Apple requires for it.') }
                if ($null -ne $osMajor) {
                    $from = [int]$known.platformMethodFromMacOS
                    if ($osMajor -ge $from -and -not (& $has 'PlatformSSO.AuthenticationMethod')) { $faults.Add("Platform SSO > Authentication Method is not set, and this Mac has macOS $osMajor, which reads that setting (macOS $from or later).") }
                    if ($osMajor -lt $from -and -not (& $has 'AuthenticationMethod')) { $faults.Add("Authentication Method (Deprecated) is not set, and this Mac has macOS $osMajor, which reads that setting (before macOS $from).") }
                }
            }
            $ssoProfiles.Add([pscustomobject]@{
                    Profile = [string]$rows[0].Profile; ProfileIdentifier = $rows[0].ProfileIdentifier; Scope = [string]$rows[0].Scope; UserName = $rows[0].UserName; InstalledUtc = $rows[0].LastSetUtc
                    ExtensionIdentifier = $extension; TeamIdentifier = $team; Type = $type; Method = $method; MethodDeprecated = $oldMethod
                    SharedDeviceKeys = $(if ($null -ne $shared -and $shared.Value -is [bool]) { $shared.Value })
                    DuringSetup = $(if ($null -ne $duringSetup -and $duringSetup.Value -is [bool]) { $duringSetup.Value }); CreateFirstUser = $(if ($null -ne $firstUser -and $firstUser.Value -is [bool]) { $firstUser.Value })
                    RegistrationToken = (& $has 'RegistrationToken'); Microsoft = $microsoft; PlatformSso = $asks; Problems = [string[]]$faults.ToArray()
                })
        }
    }
    $microsoftProfiles = @($ssoProfiles | Where-Object { $_.Microsoft })
    $asking = @($ssoProfiles | Where-Object { $_.PlatformSso })
    $asked = $(if (-not $settingsRead) { $null } else { $asking.Count -gt 0 })
    $askName = $(if ($asking.Count) { [string]$asking[0].Profile })
    $profilesPath = "$($Session.MacPrefix)commands/profiles.json"

    # ---- Platform SSO: the status ----
    $userRead = Read-ITMacText -Session $Session -Path 'commands/platform-sso-user.txt' -Request 'app-sso platform -s, as the signed-in user'
    $rootRead = Read-ITMacText -Session $Session -Path 'commands/platform-sso-root.txt' -Request 'app-sso platform -s, as root'
    foreach ($read in $userRead, $rootRead) { if ($read.Error) { Add-ITFactProblem -List $problems -Area 'Identity' -Source $read.Path -Message $read.Error } }
    $statuses = @(foreach ($pair in @(@{ Read = $userRead; As = 'the signed-in user' }, @{ Read = $rootRead; As = 'root' })) {
            if ($pair.Read.Found -and -not $pair.Read.Error) { [pscustomobject]@{ Path = $pair.Read.Path; As = $pair.As; Status = (Read-ITMacPlatformSsoStatus -Text $pair.Read.Text) } }
        })
    $rank = @{ Present = 3; None = 3; NotCollected = 2; Missing = 1 }
    $pick = {
        param([string] $Name)
        $best = $null
        foreach ($status in $statuses) { $section = $status.Status.$Name; if ($null -eq $best -or $rank[[string]$section.State] -gt $rank[[string]$best.Section.State]) { $best = [pscustomobject]@{ Section = $section; Path = $status.Path; As = $status.As } } }
        $best
    }
    # Whether the collector is before 0.1.1: true, false, or nothing when its version is not recorded. A version can
    # end in a word ('0.1.0-draft'), which [version] does not read, so its numbers alone are compared.
    $oldCollector = $null
    $collectorVersion = $null
    if ([string]$Session.MacCollection.CollectorVersion -match '^(?<numbers>[0-9]+(\.[0-9]+){1,3})' -and [version]::TryParse($Matches['numbers'], [ref] $collectorVersion)) { $oldCollector = $collectorVersion -lt [version]'0.1.1' }
    $describe = {
        param([string] $Name, [string] $What)
        $best = & $pick $Name
        $out = [pscustomobject]@{ State = 'NoEvidence'; Text = 'No evidence'; Detail = $null; Source = $null; LoginType = $null; Values = $null }
        if ($null -eq $best) {
            $out.Detail = $(if ($userRead.Reason) { [string]$userRead.Reason } elseif ($rootRead.Reason) { [string]$rootRead.Reason } else { 'The package has no output of app-sso platform -s.' })
            return $out
        }
        $section = $best.Section
        $out.Source = "$($best.Path) (app-sso platform -s, as $($best.As))"
        switch ([string]$section.State) {
            'None' { $out.State = 'NotRegistered'; $out.Text = 'Not registered'; $out.Detail = "The output has no $What configuration: (null)." }
            'NotCollected' {
                $out.State = 'NotCollected'; $out.Text = 'Not collected'
                $out.Detail = "The collector dropped every line under this heading.$(if ($oldCollector -eq $true) { ' Collector 0.1.0 also dropped the line that says there is none, so this package cannot show whether the Mac is registered; a later collector keeps it.' } elseif ($null -eq $oldCollector) { ' The collector''s version is not recorded. Collector 0.1.0 also dropped the line that says there is none, so if this package is from it, it cannot show whether the Mac is registered; a later collector keeps it.' })"
            }
            'Missing' { $out.Detail = "The output has no heading for the $What configuration." }
            'Present' {
                $out.Values = [pscustomobject]$section.Values
                $login = [string]$section.Values['loginType']
                if ($login -and $login -notmatch '^\(not collected') { $out.LoginType = $login }
                $out.State = 'Present'; $out.Text = 'Configuration present'
                $out.Detail = "The output has a $What configuration, and does not say in a value this module reads whether registration finished."
            }
        }
        $out
    }
    $deviceSso = & $describe 'Device' 'device'
    if ($deviceSso.State -eq 'Present') {
        $done = [string](Get-ITPropertyValue $deviceSso.Values 'registrationCompleted')
        if ($done -match '^(true|yes|1)$') { $deviceSso.State = 'Registered'; $deviceSso.Text = 'Registered'; $deviceSso.Detail = 'registrationCompleted is true.' }
        elseif ($done -match '^(false|no|0)$') { $deviceSso.State = 'NotRegistered'; $deviceSso.Text = 'Not registered'; $deviceSso.Detail = 'A device configuration is there, and registrationCompleted is false.' }
    }
    $userSso = & $describe 'User' 'user'
    if ($userSso.State -eq 'Present') {
        $state = [string](Get-ITPropertyValue $userSso.Values 'state')
        if ($state -and $state -notmatch '^\(not collected') {
            if ($state -match [regex]::Escape([string]$known.registeredUserState)) { $userSso.State = 'Registered'; $userSso.Text = 'Registered'; $userSso.Detail = "The user's state is $state." }
            else { $userSso.State = 'Unrecognised'; $userSso.Text = "State $(Format-ITFoundValue $state 60)"; $userSso.Detail = "The user's state is '$(Format-ITFoundValue $state 60)', which this module does not know as registered ($($known.registeredUserState))." }
        }
    }

    # ---- Platform SSO: Company Portal ----
    $portal = [pscustomobject]@{ State = 'NotKnown'; Version = $null; Minimum = [string]$known.companyPortal.minimumVersion; Detail = $null; Source = $null }
    $appsRead = Read-ITMacText -Session $Session -Path 'commands/apps.txt' -Request 'Apps in /Applications: identifier and version'
    if ($appsRead.Error) { Add-ITFactProblem -List $problems -Area 'Identity' -Source $appsRead.Path -Message $appsRead.Error; $portal.Detail = "The list of apps could not be read: $($appsRead.Error)" }
    elseif (-not $appsRead.Found) { $portal.Detail = [string]$appsRead.Reason }
    else {
        $portal.Source = $appsRead.Path
        $line = $appsRead.Text -split "`r?`n" | Where-Object { $cells = $_ -split "`t"; $cells.Count -ge 3 -and $cells[1] -ceq [string]$known.companyPortal.identifier } | Select-Object -First 1
        # The collector writes a heading and one line for each app, with tabs between the values. A file without any such
        # line is in another form: it is never read as "Company Portal is not installed".
        if (-not $line -and @($appsRead.Text -split "`r?`n" | Where-Object { ($_ -split "`t").Count -ge 3 }).Count -eq 0) {
            $portal.Detail = 'The list of apps is not in the form this module reads (app, identifier and version, with tabs between them), so whether Company Portal is installed is not known.'
            Add-ITFactProblem -List $problems -Area 'Identity' -Source $appsRead.Path -Message $portal.Detail -Kind Unrecognised
        }
        elseif (-not $line) { $portal.State = 'Missing'; $portal.Detail = 'Company Portal is not among the apps in /Applications.' }
        else {
            $portal.Version = ($line -split "`t")[2]
            $have = $null; $need = $null
            if ([version]::TryParse([string]$portal.Version, [ref] $have) -and [version]::TryParse($portal.Minimum, [ref] $need)) {
                $portal.State = $(if ($have -lt $need) { 'Old' } else { 'Ok' })
                $portal.Detail = "Company Portal $($portal.Version) is installed."
            }
            else { $portal.Detail = "Company Portal is installed; its version '$(Format-ITFoundValue $portal.Version 40)' is not in a form this module compares." }
        }
    }

    # ---- Platform SSO: what Company Portal's log says ----
    # Assigned by Intune, as far as the log goes, and not on the Mac: no installed profile asks, macOS shows no
    # registration, and the log does not end in a registered status.
    $assignedOnly = $asked -eq $false -and $deviceSso.State -eq 'NotRegistered' -and $portalLog.Evidence -eq 'Read' -and $null -ne $portalLog.Policy -and $portalLog.Policy.Current -and -not ($portalLog.Status -and $portalLog.Status.State -eq 'Registered')

    # ---- Platform SSO: the password it keeps the same, and the registration in Setup Assistant ----
    $passwordPolicy = Get-ITMacPasswordPolicyCheck -Settings $Settings -SettingsRead $settingsRead -Asking $asking -Catalog $catalog -Problems $problems -Source $profilesPath
    $duringSetup = $null
    # An area of its own: a fault in the setup's records leaves the rest of the identity facts as they are.
    try { $duringSetup = Get-ITMacSsoDuringSetup -Session $Session -Asking $asking -Through $enrollment.Through -Device $deviceSso -Portal $portal -PortalLog $portalLog -MacOSMajor $osMajor -Catalog $catalog }
    catch { Add-ITFactProblem -List $problems -Area 'Identity' -Source 'Platform SSO during setup' -Message "Whether Platform SSO was registered in Setup Assistant could not be checked: $(Get-ITErrorText $_)" }

    # ---- the sign-in addresses macOS approved for the extension ----
    $approvedDomains = $null
    try { $approvedDomains = Get-ITMacAssociatedDomain -Session $Session -ProfileName $(if ($microsoftProfiles.Count) { [string]$microsoftProfiles[0].Profile }) -Catalog $catalog -Problems $problems }
    catch { Add-ITFactProblem -List $problems -Area 'Identity' -Source 'Associated domains' -Message "Whether macOS approved Microsoft's sign-in addresses could not be checked: $(Get-ITErrorText $_)" }

    # ---- Platform SSO: the findings ----
    if ($null -ne $approvedDomains -and $approvedDomains.State -eq 'Failed') {
        $items = (@($approvedDomains.Items | Where-Object { $_.State -eq 'Failed' } | ForEach-Object { $_.Text })) -join ' '
        $findings.Add((& $makeFinding 'associatedDomains' @{ profile = $approvedDomains.Profile; items = $items } $approvedDomains.Source "swcutil show, Company Portal, service authsrv: $items" 'Platform SSO'))
    }
    if ($passwordPolicy.State -eq 'Stricter') {
        $items = (@($passwordPolicy.Items | ForEach-Object { $_.Text })) -join ' '
        $findings.Add((& $makeFinding 'passwordPolicy' @{ profile = $passwordPolicy.Profile; items = $items } $profilesPath "Passcode settings: $((@($passwordPolicy.Items | ForEach-Object { "$($_.Setting) in '$($_.Profile)'" })) -join ', '). $items" 'Platform SSO'))
    }
    if ($null -ne $duringSetup -and $duringSetup.State -eq 'NotDone') {
        $faultText = $(if ($duringSetup.Faults.Count) { "What this needs and the package shows as missing now: $($duringSetup.Faults -join ' ')" } else { 'The package does not show why: the enrollment policy and the assignments are in Intune only.' })
        $made = & $makeFinding 'duringSetup' @{ profile = $duringSetup.Profile; what = $duringSetup.Text; faults = $faultText } $profilesPath "Profile '$($duringSetup.Profile)': EnableRegistrationDuringSetup is true. $($duringSetup.Text)" 'Platform SSO'
        # Without a check of Company Portal after the setup, a registration that was removed since cannot be ruled out.
        if (-not $duringSetup.Seen) { $made.Confidence = 'Possible' }
        $findings.Add($made)
    }
    if ($assignedOnly) {
        $status = $portalLog.Status
        $before = $(if ($portalLog.LastRegistered) { " The same log last gave a registered status ($($portalLog.LastRegistered.Value)) at $(& $stampText $portalLog.LastRegistered.LastUtc) UTC." })
        $age = $(if ($captured -and $portalLog.LastWrittenUtc -and $captured -ge $portalLog.LastWrittenUtc) { $days = [int][math]::Floor(($captured - $portalLog.LastWrittenUtc).TotalDays); if ($days -ge 1) { "$days day$(if ($days -ne 1) { 's' })" } else { 'less than a day' } } else { 'an unknown time' })
        $findings.Add((& $makeFinding 'assignedNotRegistered' @{
                    line = $portalLog.Policy.Line; assigned = (& $stampText $portalLog.Policy.LastUtc)
                    status = $(if ($status) { $status.Value } else { '(none in the log)' }); statusAt = $(if ($status) { & $stampText $status.LastUtc } else { 'no time' })
                    before = $before; age = $age
                } $portalLog.Source "$(& $stampText $portalLog.Policy.LastUtc) UTC: $($portalLog.Policy.Line). $(if ($status) { "$(& $stampText $status.LastUtc) UTC: Platform SSO Registration status - $($status.Value)." }) app-sso platform -s: device: $($deviceSso.Text); user: $($userSso.Text)" 'Platform SSO'))
    }
    if ($microsoftProfiles.Count -gt 1) {
        $names = (@($microsoftProfiles | ForEach-Object { "'$($_.Profile)'" })) -join ', '
        $findings.Add((& $makeFinding 'severalProfiles' @{ count = $microsoftProfiles.Count; names = $names } $profilesPath "Payloads of type com.apple.extensiblesso for Microsoft's extension: $names" 'Platform SSO'))
    }
    foreach ($entry in @($asking | Where-Object { $_.Problems.Count -gt 0 })) {
        $findings.Add((& $makeFinding 'profile' @{ profile = $entry.Profile; problems = ($entry.Problems -join ' '); key = "psso|profile|$($entry.ProfileIdentifier)" } $profilesPath "Profile '$($entry.Profile)': $($entry.Problems -join ' ')" 'Platform SSO'))
    }
    if ($asked -eq $true) {
        if ($portal.State -in 'Missing', 'Old') {
            $findings.Add((& $makeFinding 'companyPortal' @{ profile = $askName; state = $(if ($portal.State -eq 'Missing') { 'not installed' } else { "older than $($portal.Minimum)" }); detail = $portal.Detail; minimum = $portal.Minimum } $appsRead.Path $portal.Detail 'Platform SSO'))
        }
        $deviceMissing = $deviceSso.State -eq 'NotRegistered'
        $userMissing = $userSso.State -eq 'NotRegistered'
        if ($deviceMissing -or $userMissing) {
            $who = $(if ($deviceMissing -and $userMissing) { 'the Mac and the user are' } elseif ($deviceMissing) { 'the Mac is' } else { 'the user is' })
            $what = $(if ($deviceMissing -and $userMissing) { 'no device and no user configuration' } elseif ($deviceMissing) { 'no finished device registration' } else { 'a device configuration and no user configuration' })
            $source = $(if ($deviceMissing) { $deviceSso.Source } else { $userSso.Source })
            $findings.Add((& $makeFinding 'notRegistered' @{ who = $who; what = $what; profile = $askName } $source "app-sso platform -s: device: $($deviceSso.Text); user: $($userSso.Text)" 'Platform SSO'))
        }
    }

    # ---- the errors in the logs. An area of its own: a fault there leaves the rest of the identity facts as they are ----
    $ssoErrors = $null
    try {
        $ssoErrors = Get-ITMacSsoError -Session $Session -PlatformSso ([pscustomobject]@{
                Expected      = ($asked -eq $true -or $assignedOnly)
                SharedKeysOff = (@($asking | Where-Object { $_.SharedDeviceKeys -ne $true }).Count -gt 0)
                MacOS         = $(if ($null -ne $osFact -and $osFact.Status -eq 'Found') { [string]$osFact.Value.Version })
            })
        foreach ($entry in $ssoErrors.Findings) { $findings.Add($entry) }
        foreach ($entry in $ssoErrors.Problems) { $problems.Add($entry) }
    }
    catch { Add-ITFactProblem -List $problems -Area 'Identity' -Source 'Single sign-on errors' -Message "The errors of single sign-on could not be read from the logs: $(Get-ITErrorText $_)" }

    # ---- the steps and the answer ----
    $step = { param([string] $Id, [string] $Label, [string] $State, $First, [string] $Note) [pscustomobject]@{ Id = $Id; Label = $Label; State = $State; FirstUtc = $First; LastUtc = $null; Note = $(if ($Note) { $Note }); Code = $null } }
    $ssoStep = {
        param([string] $Id, [string] $Label, $Part)
        switch ([string]$Part.State) {
            'Registered' { & $step $Id $Label 'completed' $null $null }
            'NotRegistered' { if ($asked -eq $true) { & $step $Id $Label 'notReached' $null 'not registered' } elseif ($assignedOnly) { & $step $Id $Label 'notReached' $null 'policy assigned, profile not installed' } elseif ($asked -eq $false) { & $step $Id $Label 'skipped' $null 'no profile asks for it' } else { & $step $Id $Label 'notReached' $null 'not registered' } }
            'Present' { & $step $Id $Label 'inProgress' $null 'configuration present' }
            'NotCollected' { & $step $Id $Label 'noEvidence' $null 'not collected' }
            'Unrecognised' { & $step $Id $Label 'noEvidence' $null $Part.Text }
            default { & $step $Id $Label 'noEvidence' $null $null }
        }
    }
    $steps = @(
        $(switch ($enrollment.State) { 'Intune' { & $step 'enrolled' 'Enrolled' 'completed' $enrolledUtc $null } 'OtherProvider' { & $step 'enrolled' 'Enrolled' 'completed' $enrolledUtc 'with another service' } 'None' { & $step 'enrolled' 'Enrolled' 'failed' $null 'not enrolled' } default { & $step 'enrolled' 'Enrolled' 'noEvidence' $null $null } })
        (& $ssoStep 'deviceRegistered' 'Device registered' $deviceSso)
        (& $ssoStep 'userRegistered' 'User registered' $userSso)
    )
    $ssoText = $(
        if ($deviceSso.State -eq 'Registered' -and $userSso.State -eq 'Registered') { 'The Mac and the user are registered with Platform SSO.' }
        elseif ($deviceSso.State -eq 'Registered') { "The Mac is registered with Platform SSO; the user: $($userSso.Text.ToLowerInvariant())." }
        elseif ($deviceSso.State -eq 'NotRegistered' -and $asked -eq $true) { "The profile '$askName' asks for Platform SSO, and the Mac is not registered." }
        elseif ($deviceSso.State -eq 'NotRegistered' -and $asked -eq $false) { 'No installed profile asks for Platform SSO, and the Mac is not registered with it.' }
        elseif ($deviceSso.State -eq 'NotRegistered') { 'The Mac is not registered with Platform SSO. Whether a profile asks for it is not known, as the profiles were not read.' }
        elseif ($asked -eq $true) { "The profile '$askName' asks for Platform SSO. Whether the Mac is registered is not known: the package does not show it." }
        elseif ($asked -eq $false) { 'No installed profile asks for Platform SSO. Whether the Mac is registered with it is not known: the package does not show it.' }
        else { 'Whether the Mac uses Platform SSO is not known: the package does not show it.' }
    )
    if ($assignedOnly) {
        $ssoText = "No installed profile asks for Platform SSO, and the Mac is not registered with it. Company Portal's log says a Platform SSO policy is assigned to the user$(if ($portalLog.LastRegistered) { ", and last showed the Mac as registered on $($portalLog.LastRegistered.LastUtc.ToString('yyyy-MM-dd', $culture))" })."
    }
    $enrollText = $(switch ($enrollment.State) {
            'Intune' { "This Mac is enrolled in Intune$(if ($enrollment.Through -eq 'AutomatedDeviceEnrollment') { ', through Automated Device Enrollment' } elseif ($enrollment.Through -eq 'User') { ', by the user or an administrator on the Mac' })$(if ($enrollment.UserApproved -eq $true) { ', and the enrollment is user approved' } elseif ($enrollment.UserApproved -eq $false) { ', and the enrollment is not user approved' })." }
            'OtherProvider' { "This Mac is enrolled with another management service ($($enrollment.Providers -join ', ')), not with Intune." }
            'None' { 'This Mac is not enrolled in Intune, so it gets no profiles, apps or scripts from Intune.' }
            default { "Whether this Mac is enrolled is not known. $($enrollment.Detail)" }
        })
    $evidence = $(if ($enrollment.State -eq 'Unknown' -and $deviceSso.State -eq 'NoEvidence') { 'NoEvidence' } elseif ($enrollment.State -eq 'Unknown' -or $deviceSso.State -in 'NoEvidence', 'NotCollected') { 'Partial' } else { 'Read' })
    $reason = $(if ($evidence -eq 'Partial') { $(if ($enrollment.State -eq 'Unknown') { $enrollment.Detail } else { "Platform SSO status: $($deviceSso.Detail)" }) } elseif ($evidence -eq 'NoEvidence') { "$($enrollment.Detail) $($deviceSso.Detail)" })

    $certificates = Get-ITMacCertificateFact -Session $Session -Catalog $catalog -Problems $localProblems
    foreach ($row in @($certificates.Management | Where-Object { $_.State -eq 'Expired' })) {
        $until = $row.NotAfterUtc.ToString('yyyy-MM-dd HH:mm:ss', $culture)
        $localFindings.Add((& $makeFinding 'certificateExpired' @{ provider = $row.Provider; label = $row.Label; issuer = $row.Issuer; until = $until; key = "certificate|$($row.Provider)" } $certificates.Source "issuer $($row.Issuer); notAfter $until UTC" 'Certificate'))
    }

    [pscustomobject]@{
        Identity      = [pscustomobject]@{
            PSTypeName  = 'IntuneTroubleshooter.MacIdentity'
            Evidence    = $evidence
            Reason      = $reason
            Answer      = "$enrollText$(if ($record.Unexpected) { ' macOS holds that Apple has no enrollment record for it now.' }) $ssoText"
            Join        = $null
            Enrollment  = $enrollment
            Addresses   = [object[]]$addresses
            Steps       = [object[]]$steps
            PlatformSso = [pscustomobject]@{
                Asked          = $asked
                Text           = $ssoText
                Profiles       = [object[]]$ssoProfiles.ToArray()
                ProfilesSource = $(if ($settingsRead) { $profilesPath })
                ProfilesDetail = $(if (-not $settingsRead) { 'The installed profiles were not read, so whether one asks for Platform SSO is not known.' })
                Device         = $deviceSso
                User           = $userSso
                CompanyPortal  = $portal
                PortalLog      = $portalLog
                PasswordPolicy = $passwordPolicy
                DuringSetup    = $duringSetup
                Domains        = $approvedDomains
                MacOSMajor     = $osMajor
                Expected       = [pscustomobject]@{ ExtensionIdentifier = $extensionId; TeamIdentifier = $teamId; Type = [string]$known.type }
            }
            SsoErrors   = $ssoErrors
            EndUtc      = $captured
            CapturedUtc = $captured
            References  = [pscustomobject]$references
            Findings    = $findings.ToArray()
            Problems    = $problems.ToArray()
        }
        LocalIdentity = [pscustomobject]@{
            PSTypeName   = 'IntuneTroubleshooter.LocalIdentity'
            Evidence     = $certificates.Evidence
            Reason       = $certificates.Reason
            CapturedUtc  = $captured
            Certificates = $certificates
            References   = [pscustomobject]@{ renewal = $references['certificates'] }
            Findings     = $localFindings.ToArray()
            Problems     = $localProblems.ToArray()
        }
    }
}
