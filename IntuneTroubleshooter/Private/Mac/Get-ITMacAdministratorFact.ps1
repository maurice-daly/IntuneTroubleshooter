function Get-ITMacAdministratorFact {
    <#
    .SYNOPSIS
        Who is in the group admin of a Mac, and which members the package explains: Facts.LocalAdministrators, in the
        shape the report page already knows from Windows.
    .DESCRIPTION
        Read from commands/administrators.txt (the collector asks dscl for the members and, per member, the user ID,
        the creation time, whether it is hidden, whether it is marked as disabled, and sysadminctl for the secure
        token), commands/setup.txt (when Setup Assistant finished) and commands/sign-ins.txt (who was signed in).

        Every member gets an Assessment (AdministratorsMac.json holds the words):
        - Expected: a macOS system account the catalog names (root, _mbsetupuser), or the user who was signed in.
        - Expected as well: the local administrator account Intune creates (macOS LAPS), when its name is given
          (-LapsAccount, from -MacLapsAccount), and it was created in Setup Assistant on a Mac enrolled through Automated
          Device Enrollment. The name alone is not enough: anyone can make an account with that name later. The name may
          hold {{serialNumber}}, as in the enrollment profile. Case does not count, as in a macOS sign-in.
        - NotJudged: an account created before Setup Assistant finished and not the user. On a Mac enrolled through
          Automated Device Enrollment the enrollment profile can create such an account (macOS LAPS), under a name
          the admin chooses. The package does not hold that profile, so the module says what it sees and no more.
          Also: a system account the catalog does not name, a nested group, and an account whose creation time, or
          the end of setup, could not be read.
        - Unexpected: a local account created after Setup Assistant finished that is none of the above. Each makes
          one finding, High when the account is enabled and Low when it is marked as disabled.

        The key of a member (Sid, which the page and the state of a finding match on) is its user ID, or its name when
        the user ID could not be read. A value the module does not recognise is quoted in Problems and never taken as
        normal. Nothing here reads a password or a recovery key.

        What Intune was running when an unexpected account was made is known only after the flows: Running of the member
        and Cause of its finding are filled then (Add-ITMacAdministratorRun).
    .OUTPUTS
        IntuneTroubleshooter.MacAdministrators, with Findings.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Session, $Identity, $Device, [AllowNull()][AllowEmptyString()][string] $LapsAccount)
    $catalog = Get-ITFactCatalog -Name AdministratorsMac
    $culture = [System.Globalization.CultureInfo]::InvariantCulture
    $problems = New-Object 'System.Collections.Generic.List[object]'
    $references = [ordered]@{}
    foreach ($property in $catalog.references.PSObject.Properties) { $references[$property.Name] = [pscustomobject]@{ title = [string]$property.Value.title; url = [string]$property.Value.url } }
    $result = [ordered]@{
        PSTypeName = 'IntuneTroubleshooter.MacAdministrators'
        Evidence = 'NoEvidence'; Reason = $null; Source = $null; CapturedUtc = $null; Snapshots = 0; Group = [string]$catalog.group
        Members = [object[]]@(); Removed = [object[]]@(); Laps = [pscustomobject]@{ State = 'Unknown'; ConfiguredName = $null; AccountSid = $null; AccountName = $null; Basis = $null; Detail = [string]$catalog.laps }
        Policy = $null; EventLog = $null; Join = $null; Setup = 'Unknown'; SetupFinishedUtc = $null; SignedIn = [string[]]@(); NotRead = [object[]]@()
        References = [pscustomobject]$references; Findings = [object[]]@(); Problems = [object[]]@()
    }
    $read = Read-ITMacText -Session $Session -Path ([string]$catalog.file) -Request ([string]$catalog.request)
    $result.Source = $read.Path
    if (-not $read.Found -or $read.Error) {
        if ($read.Error) { Add-ITFactProblem -List $problems -Area 'LocalAdministrators' -Source $read.Path -Message "The list of administrators could not be read: $($read.Error)" }
        $result.Reason = $(if ($read.Error) { 'The list of administrators could not be read.' } else { [string]$read.Reason })
        $result.Problems = $problems.ToArray()
        return [pscustomobject]$result
    }
    $captured = $(if ($Session.PSObject.Properties['CollectedAtUtc'] -and $Session.CollectedAtUtc -is [datetime]) { $Session.CollectedAtUtc })
    $result.CapturedUtc = $captured
    $result.Snapshots = 1

    # ---- when Setup Assistant finished, and who was signed in ----
    $setup = $null
    $setupSaid = 'the package has no record of it'
    $setupRead = Read-ITMacText -Session $Session -Path ([string]$catalog.setupFile) -Request ([string]$catalog.setupRequest)
    if ($setupRead.Found -and -not $setupRead.Error) {
        $setupSaid = 'the record does not name the time'
        foreach ($line in ($setupRead.Text -split '\r?\n')) {
            if ($line -notmatch '^setup finished \(utc\):\s*(?<v>.*?)\s*$') { continue }
            $value = [string]$Matches['v']
            $parsed = [datetime]::MinValue
            if ([datetime]::TryParseExact($value, 'yyyy-MM-dd HH:mm:ss', $culture, ([System.Globalization.DateTimeStyles]::AssumeUniversal -bor [System.Globalization.DateTimeStyles]::AdjustToUniversal), [ref] $parsed)) { $setup = $parsed }
            else { $setupSaid = "the Mac answered '$(Format-ITFoundValue $value 120)'" }
            break
        }
    }
    elseif ($setupRead.Error) { $setupSaid = 'the record could not be read'; Add-ITFactProblem -List $problems -Area 'LocalAdministrators' -Source $setupRead.Path -Message "When Setup Assistant finished could not be read: $($setupRead.Error)" }
    $result.SetupFinishedUtc = $setup
    $result.Setup = $(if ($null -ne $setup) { 'Complete' } else { 'Unknown' })

    $users = New-Object 'System.Collections.Generic.List[string]'
    $valid = '^[A-Za-z0-9_][A-Za-z0-9_.@\-]{0,254}$'
    $signRead = Read-ITMacText -Session $Session -Path 'commands/sign-ins.txt' -Request 'Who is and was signed in'
    if ($signRead.Found -and -not $signRead.Error) {
        foreach ($line in ($signRead.Text -split '\r?\n')) {
            if ($line -match '^(signed in now|last user at the sign-in window):\s*(?<v>\S.*?)\s*$') { $users.Add([string]$Matches['v']) }
        }
    }
    $console = [string](Get-ITPropertyValue $Session.MacCollection 'ConsoleUser')
    if ($console) { $users.Add($console) }
    $signedIn = [string[]]@($users | Where-Object { $_ -match $valid -and $_ -cnotin 'nobody', 'root', 'loginwindow' } | Select-Object -Unique)
    $result.SignedIn = $signedIn
    $ade = $null -ne $Identity -and [string](Get-ITPropertyValue (Get-ITPropertyValue $Identity 'Enrollment') 'Through') -eq 'AutomatedDeviceEnrollment'

    # ---- the name of the account Intune creates, when it was given ----
    $lapsGiven = "$LapsAccount".Trim()
    $lapsName = $null
    if ($lapsGiven) {
        $serial = $(if ($null -ne $Device) { Get-ITPropertyValue $Device 'SerialNumber' })
        $serialText = $(if ($null -ne $serial -and $serial.Status -eq 'Found') { "$($serial.Value)".Trim() })
        $lapsName = $lapsGiven
        if ($serialText) { $lapsName = [regex]::Replace($lapsName, '\{\{\s*serialNumber\s*\}\}', $serialText.Replace('$', '$$'), [System.Text.RegularExpressions.RegexOptions]::IgnoreCase) }
        $result.Laps.ConfiguredName = $lapsName
        $open = @([regex]::Matches($lapsName, '\{\{[^{}]*\}\}') | ForEach-Object { $_.Value } | Select-Object -Unique)
        if ($open.Count) {
            $result.Laps.State = 'NameNotUsable'
            $result.Laps.Detail = ([string]$catalog.lapsNamed.variable).Replace('{name}', "'$(Format-ITFoundValue $lapsName 100)'").Replace('{variables}', (Format-ITFoundValue ($open -join ', ') 100))
            $lapsName = $null
        }
    }

    # ---- the file: one block per member ----
    $blocks = New-Object 'System.Collections.Generic.List[object]'
    $nested = $null
    $block = $null
    $odd = New-Object 'System.Collections.Generic.List[string]'
    foreach ($line in ($read.Text -split '\r?\n')) {
        if (-not $line.Trim()) { continue }
        if ($line -match '^nested groups:\s*(?<v>.*?)\s*$') { $nested = [string]$Matches['v']; continue }
        if ($line -match '^name:\s*(?<v>\S.*?)\s*$') { $block = [ordered]@{ name = [string]$Matches['v'] }; $blocks.Add($block); continue }
        if ($null -ne $block -and $line -match '^\s+(?<k>uid|created|hidden|marked as disabled|secure token):\s*(?<v>.*?)\s*$') { $block[[string]$Matches['k']] = [string]$Matches['v']; continue }
        $odd.Add($line)
    }
    if ($odd.Count) { Add-ITFactProblem -List $problems -Area 'LocalAdministrators' -Source $read.Path -Kind Unrecognised -Message "$($odd.Count) line(s) of the list of administrators are not in a form this module knows; the first: '$(Format-ITFoundValue $odd[0] 120)'" }
    $stamp = { param($At) $At.ToString('yyyy-MM-dd HH:mm:ss', $culture) }
    $fill = { param([string] $Template, [hashtable] $Values) foreach ($key in $Values.Keys) { $Template = $Template.Replace("{$key}", [string]$Values[$key]) }; $Template }
    $first = [int]$catalog.firstUserId
    $margin = [int]$catalog.setupMarginSeconds
    $keys = @{}
    $members = New-Object 'System.Collections.Generic.List[object]'
    foreach ($entry in $blocks) {
        $name = [string]$entry.name
        $uidText = $(if ($entry.Contains('uid')) { [string]$entry['uid'] })
        $uid = $null
        # TryParse, not a cast: digits other than 0 to 9 also match \d, and must not end the facts.
        $uidNumber = [long]0
        if ($uidText -match '^-?\d{1,10}$' -and [long]::TryParse($uidText, [System.Globalization.NumberStyles]::AllowLeadingSign, $culture, [ref] $uidNumber)) { $uid = $uidNumber }
        elseif ($null -ne $uidText) { Add-ITFactProblem -List $problems -Area 'LocalAdministrators' -Source $read.Path -Kind Unrecognised -Message "The user ID of '$(Format-ITFoundValue $name 80)' is not a number: '$(Format-ITFoundValue $uidText 120)'" }
        $key = $(if ($null -ne $uid) { [string]$uid } else { $name })
        if ($keys.ContainsKey($key)) { $key = "$key ($name)" }
        $keys[$key] = $true

        $createdText = $(if ($entry.Contains('created')) { [string]$entry['created'] })
        $created = $null
        # Seconds since 1970. A number no date can hold (the year 10000 or later) is not a time: the account is then one
        # whose creation time could not be read, with what the Mac answered (the rule noCreated below).
        $createdSeconds = [double]0
        if ($createdText -match '^\d{1,12}(\.\d+)?$' -and [double]::TryParse($createdText, [System.Globalization.NumberStyles]::AllowDecimalPoint, $culture, [ref] $createdSeconds) -and $createdSeconds -lt 253402300800) { $created = ([datetime]'1970-01-01T00:00:00Z').ToUniversalTime().AddSeconds([math]::Floor($createdSeconds)) }

        $hiddenText = $(if ($entry.Contains('hidden')) { [string]$entry['hidden'] })
        $hidden = $null
        if ($hiddenText -match 'No such key') { $hidden = $false }
        elseif ($hiddenText -match 'IsHidden:\s*(1|YES|true)$') { $hidden = $true }
        elseif ($hiddenText -match 'IsHidden:\s*(0|NO|false)$') { $hidden = $false }
        elseif ($hiddenText) { Add-ITFactProblem -List $problems -Area 'LocalAdministrators' -Source $read.Path -Kind Unrecognised -Message "Whether '$(Format-ITFoundValue $name 80)' is hidden: '$(Format-ITFoundValue $hiddenText 120)'" }

        $disabledText = $(if ($entry.Contains('marked as disabled')) { [string]$entry['marked as disabled'] })
        $disabled = $null
        if ($disabledText -ceq 'yes') { $disabled = $true } elseif ($disabledText -ceq 'no') { $disabled = $false }
        elseif ($disabledText) { Add-ITFactProblem -List $problems -Area 'LocalAdministrators' -Source $read.Path -Kind Unrecognised -Message "Whether '$(Format-ITFoundValue $name 80)' is marked as disabled: '$(Format-ITFoundValue $disabledText 120)'" }

        $tokenText = $(if ($entry.Contains('secure token')) { [string]$entry['secure token'] })
        $token = $null
        if ($tokenText -match 'Secure token is (?<v>ENABLED|DISABLED)') { $token = ($Matches['v'] -ceq 'ENABLED') }

        $system = ($null -ne $uid -and $uid -lt $first) -or $null -ne (Get-ITPropertyValue $catalog.systemAccounts $name)
        $assessment = 'NotJudged'; $rule = 'unknown'; $why = $null
        $values = @{ first = $first; created = $(if ($null -ne $created) { & $stamp $created }); setup = $(if ($null -ne $setup) { & $stamp $setup }) }
        $known = [string](Get-ITPropertyValue $catalog.systemAccounts $name)
        # The margin is taken off the creation time, which is 1970 or later: added to a setup time at the end of the calendar it would be an error.
        $inSetup = $null -ne $created -and $null -ne $setup -and $created.AddSeconds(-$margin) -le $setup
        $named = $null -ne $lapsName -and -not $system -and [string]::Equals($name, $lapsName, [System.StringComparison]::OrdinalIgnoreCase)
        $isLaps = $named -and $inSetup -and $ade
        if ($known) { $assessment = 'Expected'; $rule = 'system'; $why = $known }
        elseif ($system) { $rule = 'unknownSystem'; $why = & $fill ([string]$catalog.why.unknownSystem) $values }
        elseif ($isLaps) { $assessment = 'Expected'; $rule = 'laps'; $why = (& $fill ([string]$catalog.why.laps) $values) + $(if ($token -eq $true) { [string]$catalog.why.lapsToken } else { '' }) }
        elseif ($signedIn -ccontains $name) { $assessment = 'Expected'; $rule = 'user'; $why = [string]$catalog.why.user }
        elseif ($null -eq $created) {
            $rule = 'noCreated'
            $values.value = $(if ($createdText) { "the Mac answered '$(Format-ITFoundValue $createdText 100)'" } else { 'the collector did not record it' })
            $why = & $fill ([string]$catalog.why.noCreated) $values
        }
        elseif ($null -eq $setup) { $rule = 'noSetup'; $values.value = $setupSaid; $why = & $fill ([string]$catalog.why.noSetup) $values }
        elseif ($inSetup) {
            $rule = $(if ($ade) { 'setupAde' } else { 'setup' })
            $why = (& $fill ([string]$catalog.why.$rule) $values) + $(if ($ade -and $token -eq $false) { [string]$catalog.why.noToken } else { '' }) + $(if ($ade -and -not $lapsGiven) { [string]$catalog.why.lapsHint } else { '' })
        }
        else { $assessment = 'Unexpected'; $rule = 'later'; $why = & $fill ([string]$catalog.why.later) $values }
        # An account with the given name that is not taken as Intune's: why not.
        $lapsNote = ''
        if ($isLaps) { $result.Laps.State = 'Named'; $result.Laps.AccountSid = $key; $result.Laps.AccountName = $name; $result.Laps.Basis = 'Supplied' }
        elseif ($named) {
            $lapsNote = [string]$catalog.why.$(if ($null -eq $created -or $null -eq $setup) { 'lapsUnknown' } elseif (-not $inSetup) { 'lapsLater' } else { 'lapsNotAde' })
            $why += $lapsNote
            if ($result.Laps.State -ne 'Named') { $result.Laps.State = 'NameOnly' }
        }

        $more = @(
            [pscustomobject]@{ Label = 'Hidden from the sign-in window'; Value = $(if ($hidden -eq $true) { 'Yes' } elseif ($hidden -eq $false) { 'No' } else { $null }) }
            [pscustomobject]@{ Label = 'Secure token'; Value = $(if ($token -eq $true) { 'Yes' } elseif ($token -eq $false) { 'No' } else { $null }) }
        )
        $members.Add([pscustomobject]@{
                Sid = $key; Name = $name; Kind = 'Local'; Type = $(if ($system) { [string]$catalog.types.system } else { [string]$catalog.types.local })
                # macOS decides in other ways too whether a system account can sign in, so "not marked as disabled" says nothing about one.
                Enabled = $(if ($disabled -eq $true) { $false } elseif ($disabled -eq $false -and -not $system) { $true } else { $null })
                Assessment = $assessment; Rule = $rule; Why = $why; Policy = $null; LapsNote = $(if ($lapsNote) { $lapsNote })
                UserId = $uid; Hidden = $hidden; SecureToken = $token; More = [object[]]$more
                CreatedUtc = $created; CreatedBy = $null; CreatedBySystem = $null; AddedUtc = $null; AddedBy = $null; AddedBySystem = $null
                SeenAfterUtc = $null; SeenByUtc = $null; When = $(if ($null -ne $created) { 'Created' }); WhenText = $(if ($null -ne $created) { "It was created at $(& $stamp $created) UTC." } else { 'When it was created is not known.' })
                Running = [object[]]@(); Records = [object[]]@(); ReadError = $null
            })
    }
    if ($null -eq $nested) { Add-ITFactProblem -List $problems -Area 'LocalAdministrators' -Source $read.Path -Kind Unrecognised -Message 'The list of administrators has no line about nested groups, so a group inside the group admin would not be seen.' }
    elseif ($nested -notmatch 'No such key') {
        $ids = @([regex]::Matches($nested, '[0-9A-Fa-f]{8}(-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}') | ForEach-Object { $_.Value.ToUpperInvariant() } | Select-Object -Unique)
        if ($ids.Count -eq 0) { Add-ITFactProblem -List $problems -Area 'LocalAdministrators' -Source $read.Path -Kind Unrecognised -Message "The groups inside the group admin: '$(Format-ITFoundValue $nested 160)'" }
        foreach ($id in $ids) {
            $members.Add([pscustomobject]@{
                    Sid = $id; Name = "Group $id"; Kind = 'Group'; Type = [string]$catalog.types.group; Enabled = $null
                    Assessment = 'NotJudged'; Rule = 'nested'; Why = [string]$catalog.why.nested; Policy = $null; LapsNote = $null
                    UserId = $null; Hidden = $null; SecureToken = $null; More = [object[]]@()
                    CreatedUtc = $null; CreatedBy = $null; CreatedBySystem = $null; AddedUtc = $null; AddedBy = $null; AddedBySystem = $null
                    SeenAfterUtc = $null; SeenByUtc = $null; When = $null; WhenText = $null
                    Running = [object[]]@(); Records = [object[]]@(); ReadError = $null
                })
        }
    }
    if ($members.Count -eq 0) {
        $result.Reason = 'The list of administrators names no member. The root account is always one, so the list was not read as expected.'
        Add-ITFactProblem -List $problems -Area 'LocalAdministrators' -Source $read.Path -Kind Unrecognised -Message $result.Reason
        $result.Problems = $problems.ToArray()
        return [pscustomobject]$result
    }
    $result.Evidence = 'Read'
    if ($null -ne $lapsName) {
        if ($result.Laps.State -eq 'Unknown') { $result.Laps.State = 'NameNotFound' }
        $words = [string]$catalog.lapsNamed.$(switch ($result.Laps.State) { 'Named' { 'matched' } 'NameOnly' { 'other' } default { 'absent' } })
        $result.Laps.Detail = $words.Replace('{name}', "'$(Format-ITFoundValue $lapsName 100)'")
    }
    $order = @{ Unexpected = 0; NotJudged = 1; Expected = 2 }
    $result.Members = [object[]]@($members | Sort-Object @{ Expression = { $order[$_.Assessment] } }, @{ Expression = { $_.Enabled -eq $false } }, Name, Sid)

    # ---- one finding per account that nothing explains ----
    $words = $catalog.finding
    $number = 0
    $result.Findings = [object[]]@(foreach ($member in $result.Members) {
            if ($member.Assessment -ne 'Unexpected') { continue }
            $number++
            $state = $(if ($member.Enabled -eq $true) { 'It is not marked as disabled.' } elseif ($member.Enabled -eq $false) { 'It is marked as disabled.' } else { 'Whether it is disabled is not known.' })
            [pscustomobject]@{
                PSTypeName      = 'IntuneTroubleshooter.FactFinding'
                Id              = "$($words.id).$number"
                Category        = 'LocalAdministrators'
                Title           = "$($member.Name) is an unexpected local administrator"
                Severity        = $(if ($member.Enabled -eq $false) { [string]$words.disabledSeverity } else { [string]$words.enabledSeverity })
                Confidence      = [string]$words.confidence
                Summary         = & $fill ([string]$words.summary) @{ name = $member.Name; created = (& $stamp $member.CreatedUtc); setup = (& $stamp $setup); state = $state; hidden = $(if ($member.Hidden -eq $true) { [string]$words.hidden } else { '' }); laps = [string]$member.LapsNote }
                Cause           = $null
                CauseConfidence = $null
                Mark            = $null
                Recommendations = [string[]]@($words.recommendations)
                References      = @(foreach ($name in @($words.references)) { if ($references.Contains([string]$name)) { $references[[string]$name] } })
                Evidence        = @(
                    [pscustomobject]@{ PSTypeName = 'IntuneTroubleshooter.Evidence'; SourceFile = $read.Path; Record = $null; Timestamp = $captured; TimeBasis = 'Utc'; EventId = $null; CorrelationId = $null; Excerpt = "Member of $($catalog.group): $($member.Name) (user ID $($member.Sid)); created $(& $stamp $member.CreatedUtc) UTC; $(if ($member.Enabled -eq $false) { 'marked as disabled' } else { 'not marked as disabled' })$(if ($member.Hidden -eq $true) { '; hidden' })" }
                    [pscustomobject]@{ PSTypeName = 'IntuneTroubleshooter.Evidence'; SourceFile = $setupRead.Path; Record = $null; Timestamp = $captured; TimeBasis = 'Utc'; EventId = $null; CorrelationId = $null; Excerpt = "setup finished (utc): $(& $stamp $setup)" }
                )
                Setting         = $null
                InstanceKey     = $member.Sid
                Subject         = "Local account $($member.Name)"
                Problem         = New-ITFindingProblem ([string]$words.title) ([string]$words.many)
                ErrorCode       = $null
            }
        })
    $result.Problems = $problems.ToArray()
    [pscustomobject]$result
}
