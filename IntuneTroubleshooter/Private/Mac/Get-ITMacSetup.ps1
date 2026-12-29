function Read-ITMacMdmLog {
    <#
    .SYNOPSIS
        Reads the collector's copy of macOS's log of MDM commands (logs/mdm-commands.log, from MCXTools.log): each command
        about a profile or an app, with what the Mac answered.
    .DESCRIPTION
        The file starts with three lines of the collector (when the log was last changed, in UTC, and the times of its first
        and last record) and goes on with the log's own lines:
            Oct  7 09:04:18 mdmclient[8044] [*] [0:MDMDaemon:<0xe9c1>] Processing server request: InstallProfile for: <Device> (...)
        A command is put together from up to four lines: the request ('Processing server request'), the profile's name
        ('=== CPF_InstallProfile ==='), the error ('[ErrorChain.0]') and the answer ('Sending HTTP request'). Request and answer share
        the command's ID; the name and the error share the request's thread.

        The times are the Mac's local time without a year (checked against a profile's own install date). The year comes from the time the file
        was last changed: counted back from the last line, a time that would be later than the one after it is of the year before.
        Without that time, or without the Mac's time zone, UTC times are empty and never guessed.

        Apple does not document the log. A line in another form is counted in Unread, and an answer that is not one of Apple's
        is kept as found and listed in Unrecognised.
    .OUTPUTS
        An object with Commands, FirstUtc, LastUtc, Unread, Unrecognised and Warnings. Each command has Command, Id, Scope, Name,
        Identifier, Answer, Code, Reason, TimeUtc, LocalTime, Original, TimeBasis, Line and Text (its lines as written).
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseLiteralInitializerForHashtable', '', Justification = 'Threads and command IDs are compared as written; a literal is case-insensitive.')]
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyString()][string] $Text, [System.TimeZoneInfo] $TimeZone, [string[]] $KnownAnswer = @('Acknowledged', 'Error', 'NotNow', 'CommandFormatError'))
    $culture = [System.Globalization.CultureInfo]::InvariantCulture
    $none = [System.Globalization.DateTimeStyles]::None
    $warnings = New-Object 'System.Collections.Generic.List[string]'
    $unrecognised = New-Object 'System.Collections.Generic.List[string]'
    $commands = New-Object 'System.Collections.Generic.List[object]'
    $guid = '[0-9A-Fa-f]{8}-(?:[0-9A-Fa-f]{4}-){3}[0-9A-Fa-f]{12}'
    $head = [regex]'^(?<at>[A-Z][a-z]{2} [ \d]\d \d{2}:\d{2}:\d{2}) [^\[]+\[\d+\] \[[^\]]*\] \[(?<uid>\d+):(?<part>[^\]]*)\] (?<message>.*)$'
    $changed = $null
    $edge = @{ first = $null; last = $null }
    $unread = 0
    $byId = New-Object System.Collections.Hashtable ([System.StringComparer]::OrdinalIgnoreCase)
    $byThread = New-Object System.Collections.Hashtable ([System.StringComparer]::Ordinal)
    $new = {
        param([string] $Command, [string] $Id, [string] $Uid, [string] $At, [int] $Line)
        [pscustomobject]@{
            Command = $Command; Id = $Id; Scope = $(if ($Uid -eq '0') { 'Device' } else { 'User' }); Name = $null; Identifier = $null; Answer = $null; Code = $null; Reason = $null
            TimeUtc = $null; LocalTime = $null; Original = $At; TimeBasis = 'Unknown'; Line = $Line; Text = (New-Object 'System.Collections.Generic.List[string]')
        }
    }
    $number = 0
    foreach ($line in ($Text -split "`r?`n")) {
        $number++
        if (-not $line.Trim()) { continue }
        if ($line -match '^file changed \(utc\): (.+?)\s*$') {
            $parsed = [datetime]::MinValue
            if ([datetime]::TryParseExact($Matches[1], 'yyyy-MM-dd HH:mm:ss', $culture, ([System.Globalization.DateTimeStyles]::AssumeUniversal -bor [System.Globalization.DateTimeStyles]::AdjustToUniversal), [ref] $parsed)) { $changed = $parsed }
            else { $warnings.Add("When the log was last changed is not a time this module reads: '$(Format-ITFoundValue $Matches[1] 60)'.") }
            continue
        }
        if ($line -match '^(first|last) record: (.*?)\s*$') { $edge[$Matches[1]] = [string]$Matches[2]; continue }
        # The check-ins with the MDM server are read by Read-ITMacMdmCheckIn, not here.
        if ($line -cmatch '\] (?:<<<<< Received |APS: Received push message|\[CE\] Sending |>>>>> Sending HTTP request \([A-Z]+\) \[[A-Za-z]+\])') { continue }
        $found = $head.Match($line)
        if (-not $found.Success) { $unread++; continue }
        $message = $found.Groups['message'].Value
        $at = $found.Groups['at'].Value
        $uid = $found.Groups['uid'].Value
        $thread = $(if ($found.Groups['part'].Value -match '<0x[0-9a-f]+>') { "$uid|$($Matches[0])" } else { "$uid|" })
        if ($message -match "^Processing server request: (?<command>\w+) for: <[^>]*> \((?<id>$guid)\)") {
            $entry = & $new $Matches['command'] $Matches['id'] $uid $at $number
            $entry.Text.Add($line)
            $byId[$entry.Id] = $entry
            $byThread[$thread] = $entry
            $commands.Add($entry)
        }
        elseif ($message -match "^=== CPF_InstallProfile === (?<name>.*) \((?<identifier>.*?):$guid\) \(user: ") {
            $entry = $byThread[$thread]
            # macOS installs profiles of its own too, without a command from the server. That is no answer to one, so the line is passed over.
            if ($null -eq $entry -or $entry.Command -cne 'InstallProfile') { continue }
            if ($null -ne $entry.Name) { $unread++; continue }
            $entry.Name = [string]$Matches['name']
            $entry.Identifier = [string]$Matches['identifier']
            $entry.Text.Add($line)
        }
        elseif ($message -match '^\[ErrorChain\.\d+\] \((?<command>\w+)\) \[(?<code>[^\]]*)\] (?<reason>.*)$') {
            $entry = $byThread[$thread]
            if ($null -eq $entry -or $entry.Command -cne $Matches['command']) { $unread++; continue }
            # The first error of the chain is the one macOS reports; the lines after it are kept in the text.
            if ($null -eq $entry.Code) { $entry.Code = [string]$Matches['code']; $entry.Reason = ([string]$Matches['reason']).Trim() -replace '(?<=[.!])>$', '' }
            $entry.Text.Add($line)
        }
        elseif ($message -match "Sending HTTP request \([A-Z]+\) \[(?<answer>[A-Za-z]+)\((?<command>\w+)\):(?<id>$guid)\]") {
            $answer = [string]$Matches['answer']
            $entry = $byId[[string]$Matches['id']]
            if ($null -eq $entry) {
                # The request is from before the log begins: the answer still says what became of the command.
                $entry = & $new $Matches['command'] $Matches['id'] $uid $at $number
                $byId[$entry.Id] = $entry
                $commands.Add($entry)
            }
            $entry.Answer = $answer
            $entry.Original = $at
            $entry.Text.Add($line)
            if ($KnownAnswer -cnotcontains $answer) { $unrecognised.Add($answer) }
        }
        else { $unread++ }
    }

    # The year, counted back from the last change of the file, in the Mac's own time.
    $utcOf = @{}
    $localOf = @{}
    $basisOf = @{}
    $marks = New-Object 'System.Collections.Generic.List[object]'
    if ($edge['first']) { $marks.Add([pscustomobject]@{ Key = 'first'; At = $edge['first'] }) }
    for ($i = 0; $i -lt $commands.Count; $i++) { $marks.Add([pscustomobject]@{ Key = $i; At = $commands[$i].Original }) }
    if ($edge['last']) { $marks.Add([pscustomobject]@{ Key = 'last'; At = $edge['last'] }) }
    if ($null -ne $changed -and $null -ne $TimeZone) {
        $after = [datetime]::SpecifyKind([System.TimeZoneInfo]::ConvertTimeFromUtc($changed, $TimeZone), [System.DateTimeKind]::Unspecified)
        $year = $after.Year
        for ($i = $marks.Count - 1; $i -ge 0; $i--) {
            $read = $null
            # A 29 February exists in some years only, so the years before are tried too.
            foreach ($try in $year, ($year - 1), ($year - 2), ($year - 3), ($year - 4)) {
                $parsed = [datetime]::MinValue
                if (-not [datetime]::TryParseExact("$try $($marks[$i].At -replace '\s+', ' ')", 'yyyy MMM d HH:mm:ss', $culture, $none, [ref] $parsed)) { continue }
                # Lines can be a little out of order, and the clock goes back an hour in autumn.
                if ($parsed -gt (Add-ITTimeSpan -Time $after -Minutes 120)) { continue }
                $read = $parsed
                break
            }
            if ($null -eq $read) { continue }
            $after = $read
            $year = $read.Year
            $converted = ConvertTo-ITUtcTime -LocalTime $read -TimeZone $TimeZone
            $localOf[$marks[$i].Key] = $read
            $utcOf[$marks[$i].Key] = $converted.Utc
            $basisOf[$marks[$i].Key] = $converted.TimeBasis
        }
    }
    elseif ($commands.Count -gt 0) { $warnings.Add("The log's times are the Mac's local time without a year, and $(if ($null -eq $changed) { 'when the log was last changed is not in the package' } else { "the Mac's time zone is not known on this computer" }), so they are not converted to UTC.") }
    for ($i = 0; $i -lt $commands.Count; $i++) {
        if ($utcOf.ContainsKey($i)) { $commands[$i].TimeUtc = $utcOf[$i]; $commands[$i].LocalTime = $localOf[$i]; $commands[$i].TimeBasis = $basisOf[$i] }
        $commands[$i].Text = $commands[$i].Text -join "`n"
    }
    [pscustomobject]@{ Commands = $commands.ToArray(); FirstUtc = $utcOf['first']; LastUtc = $utcOf['last']; Unread = $unread; Unrecognised = [string[]]@($unrecognised | Select-Object -Unique); Warnings = $warnings.ToArray() }
}

function Get-ITMacSetupEvidence {
    <#
    .SYNOPSIS
        What a Mac package says about its enrollment and setup, put together once for a session: the flow (Register-ITMacSetupSource)
        and the facts (Get-ITMacSetupFact) read the same evidence.
    .DESCRIPTION
        From four files, each read on its own, so that one that is missing or cannot be read leaves the others:
        - commands/profiles.json: when the management profile (the one with the com.apple.mdm payload) was installed, which is when
          the Mac enrolled, and when each other profile was. It lists the profiles installed at collection: one that was replaced since has the
          later date, and one that was removed is not there.
        - commands/setup.txt: when Setup Assistant finished.
        - commands/install-history.json: what was installed. The list says who ran the installer, never who asked for it.
        - logs/mdm-commands.log: the profiles the MDM server sent and what the Mac answered (Read-ITMacMdmLog).

        Order says whether the Mac enrolled in Setup Assistant ('During') or after it ('After'). A profile is told from another by its identifier
        and level; its UUID changes with every version. A refusal is Mended when the Mac accepted the same profile later in the log, or
        when the installed one is newer than the last refusal.
    .OUTPUTS
        An object with EnrolledUtc, FinishedUtc, Order, WindowEndUtc, AppsEndUtc, Management, Profiles, Installs, Refused, Log, the files read
        (Sources) and Problems.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseLiteralInitializerForHashtable', '', Justification = 'Names and identifiers are compared as written; a literal is case-insensitive.')]
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Session)
    $cached = $null
    if ($Session.Cache.TryGetValue('MacSetupEvidence', [ref] $cached)) { return $cached }
    $catalog = Get-ITFactCatalog -Name SetupMac
    $culture = [System.Globalization.CultureInfo]::InvariantCulture
    $toUtc = [System.Globalization.DateTimeStyles]::AssumeUniversal -bor [System.Globalization.DateTimeStyles]::AdjustToUniversal
    $problems = New-Object 'System.Collections.Generic.List[object]'
    $window = Get-ITPropertyValue $catalog 'window'
    $minutes = Get-ITMacRuleNumber -Rule $window -Name 'profileMinutes' -Default 60
    $hours = Get-ITMacRuleNumber -Rule $window -Name 'appHours' -Default 24
    $sources = [ordered]@{}
    $source = {
        param([string] $Name, $Read)
        $sources[$Name] = [pscustomobject]@{ Name = $Name; Path = $Read.Path; Present = ($Read.Found -and -not $Read.Error); Reason = $(if ($Read.Error) { "$($Read.Path) could not be read: $($Read.Error)" } elseif (-not $Read.Found) { [string]$Read.Reason }); FirstUtc = $null; LastUtc = $null }
        if ($Read.Error) { Add-ITFactProblem -List $problems -Area 'Setup' -Source $Read.Path -Message "It could not be read: $($Read.Error)" }
    }

    # ---- the installed profiles ----
    $management = $null
    $profiles = New-Object 'System.Collections.Generic.List[object]'
    $installedBy = New-Object System.Collections.Hashtable ([System.StringComparer]::Ordinal)
    $read = Read-ITMacJson -Session $Session -Path 'commands/profiles.json' -Request 'profiles show -all'
    & $source 'Setup:Profiles' $read
    $profilesRead = $sources['Setup:Profiles'].Present
    if ($profilesRead -and $read.Data -isnot [System.Management.Automation.PSCustomObject]) {
        $sources['Setup:Profiles'].Present = $false
        $sources['Setup:Profiles'].Reason = "$($read.Path) does not hold an object with a list of profiles for the computer and for each user, the form this module reads."
        Add-ITFactProblem -List $problems -Area 'Setup' -Source $read.Path -Kind Unrecognised -Message 'It does not hold an object with a list of profiles for the computer and for each user, so when the Mac enrolled is not known.'
        $profilesRead = $false
    }
    if ($profilesRead) {
        $record = 0
        foreach ($owner in $read.Data.PSObject.Properties) {
            $scope = $(if ($owner.Name -ceq '_computerlevel') { 'Device' } else { 'User' })
            foreach ($item in (Get-ITJsonArray $owner.Value)) {
                # Named by the settings facts, which read the same file. A list with such an entry does not prove that a profile is not there.
                if ($item -isnot [System.Management.Automation.PSCustomObject]) { $profilesRead = $false; continue }
                $record++
                $identifier = [string](Get-ITPropertyValue $item 'ProfileIdentifier')
                $name = [string](Get-ITPropertyValue $item 'ProfileDisplayName')
                # In quotes: a cast of nothing to [string] is null, and a profile can lack its date.
                $rawDate = "$(Get-ITPropertyValue $item 'ProfileInstallDate')"
                $parsed = [datetimeoffset]::MinValue
                $utc = $null
                # A date in another form is named by the settings facts, which read the same file.
                if ([datetimeoffset]::TryParseExact($rawDate.Trim(), 'yyyy-MM-dd HH:mm:ss zzz', $culture, [System.Globalization.DateTimeStyles]::None, [ref] $parsed)) { $utc = $parsed.UtcDateTime }
                $types = [string[]]@(foreach ($payload in (Get-ITJsonArray (Get-ITPropertyValue $item 'ProfileItems'))) { [string](Get-ITPropertyValue $payload 'PayloadType') })
                $entry = [pscustomobject]@{
                    Name = $(if ($name) { $name } elseif ($identifier) { $identifier } else { "Profile $record (no name collected)" }); Identifier = $identifier; Scope = $scope; InstalledUtc = $utc
                    DateText = $rawDate; Management = ($types -ccontains 'com.apple.mdm'); Record = $record; When = 'Unknown'
                }
                if ($entry.Management -and $scope -eq 'Device' -and $null -eq $management) { $management = $entry }
                $profiles.Add($entry)
                if ($identifier) { $installedBy["$scope|$identifier"] = $entry }
            }
        }
    }
    $enrolled = $(if ($null -ne $management) { $management.InstalledUtc })

    # ---- the end of Setup Assistant ----
    $finished = $null
    $setupRead = Read-ITMacText -Session $Session -Path 'commands/setup.txt' -Request 'What Setup Assistant left behind'
    & $source 'Setup:Assistant' $setupRead
    if ($sources['Setup:Assistant'].Present -and $setupRead.Text -match '(?m)^setup finished \(utc\):[ \t]*(?<v>.*?)[ \t]*\r?$') {
        $value = [string]$Matches['v']
        $parsed = [datetime]::MinValue
        if ([datetime]::TryParseExact($value, 'yyyy-MM-dd HH:mm:ss', $culture, $toUtc, [ref] $parsed)) { $finished = $parsed }
        else { Add-ITFactProblem -List $problems -Area 'Setup' -Source $setupRead.Path -Kind Unrecognised -Message "When Setup Assistant finished is not a time this module reads: '$(Format-ITFoundValue $value 120)'" }
    }
    elseif ($sources['Setup:Assistant'].Present) { Add-ITFactProblem -List $problems -Area 'Setup' -Source $setupRead.Path -Kind Unrecognised -Message 'It has no line that says when Setup Assistant finished, in the form this module reads.' }
    $order = 'Unknown'
    if ($null -ne $enrolled -and $null -ne $finished) { $order = $(if ($finished -ge $enrolled) { 'During' } else { 'After' }) }
    $start = $(if ($null -ne $enrolled) { $enrolled } else { $finished })
    $windowEnd = $null
    $appsEnd = $null
    if ($null -ne $start) {
        $windowEnd = Add-ITTimeSpan -Time $start -Minutes $minutes
        $settled = $start
        if ($null -ne $finished -and $finished -gt $start) { $settled = $finished; if ($finished -gt $windowEnd) { $windowEnd = $finished } }
        $appsEnd = Add-ITTimeSpan -Time $settled -Minutes (60 * $hours)
        foreach ($entry in $profiles) { if ($null -ne $entry.InstalledUtc) { $entry.When = $(if ($entry.InstalledUtc -le $windowEnd) { 'Setup' } else { 'Later' }) } }
    }

    # ---- what was installed ----
    $installs = New-Object 'System.Collections.Generic.List[object]'
    $history = [pscustomobject]@{ Total = $null; AppleLeftOut = $null }
    # The first install of each package since the enrollment, whenever it was: Add-ITMacSetupProgress looks assigned apps up here.
    $firstOf = New-Object System.Collections.Hashtable ([System.StringComparer]::OrdinalIgnoreCase)
    $installRead = Read-ITMacJson -Session $Session -Path 'commands/install-history.json' -Request '/Library/Receipts/InstallHistory.plist'
    & $source 'Setup:Installs' $installRead
    if ($sources['Setup:Installs'].Present -and (Get-ITPropertyValue $installRead.Data 'entries') -isnot [System.Collections.IList]) {
        $sources['Setup:Installs'].Present = $false
        $sources['Setup:Installs'].Reason = "$($installRead.Path) has no list of what was installed in the form this module reads."
        Add-ITFactProblem -List $problems -Area 'Setup' -Source $installRead.Path -Kind Unrecognised -Message 'It has no list of what was installed in the form this module reads.'
    }
    if ($sources['Setup:Installs'].Present) {
        $notApps = [string[]]@(Get-ITPropertyList (Get-ITPropertyValue $catalog 'notApps') 'by')
        $history.Total = Get-ITPropertyValue $installRead.Data 'total'
        $history.AppleLeftOut = Get-ITPropertyValue $installRead.Data 'appleLeftOut'
        $byName = New-Object System.Collections.Hashtable ([System.StringComparer]::Ordinal)
        $record = 0
        $badDates = 0
        $first = $null
        $last = $null
        foreach ($item in (Get-ITJsonArray (Get-ITPropertyValue $installRead.Data 'entries'))) {
            $record++
            $parsed = [datetime]::MinValue
            if (-not [datetime]::TryParseExact([string](Get-ITPropertyValue $item 'date'), "yyyy-MM-dd'T'HH:mm:ss'Z'", $culture, $toUtc, [ref] $parsed)) { $badDates++; continue }
            if ($null -eq $first -or $parsed -lt $first) { $first = $parsed }
            if ($null -eq $last -or $parsed -gt $last) { $last = $parsed }
            $by = [string](Get-ITPropertyValue $item 'by')
            if ($notApps -ccontains $by -or $null -eq $start) { continue }
            $name = [string](Get-ITPropertyValue $item 'name')
            if (-not $name) { $name = '(no name recorded)' }
            if ($parsed -ge $start) {
                foreach ($package in @(Get-ITPropertyList $item 'packages')) {
                    $known = $firstOf[[string]$package]
                    if ($package -and ($null -eq $known -or $parsed -lt $known.FirstUtc)) { $firstOf[[string]$package] = [pscustomobject]@{ FirstUtc = $parsed; Name = $name } }
                }
            }
            $entry = $byName[$name]
            $inside = $parsed -ge $start -and $parsed -le $appsEnd
            if ($null -eq $entry) {
                if (-not $inside) { continue }
                $entry = [pscustomobject]@{ Name = $name; Version = [string](Get-ITPropertyValue $item 'version'); By = $by; FirstUtc = $parsed; LastUtc = $parsed; Count = 0; CountAll = 0; Record = $record }
                $byName[$name] = $entry
                $installs.Add($entry)
            }
            $entry.CountAll++
            if ($inside) { $entry.Count++ }
            if ($parsed -lt $entry.FirstUtc -and $inside) { $entry.FirstUtc = $parsed; $entry.Record = $record }
            if ($parsed -gt $entry.LastUtc) { $entry.LastUtc = $parsed }
        }
        $sources['Setup:Installs'].FirstUtc = $first
        $sources['Setup:Installs'].LastUtc = $last
        if ($badDates) { Add-ITFactProblem -List $problems -Area 'Setup' -Source $installRead.Path -Kind Unrecognised -Message "$badDates entry(ies) of the list of what was installed have a date this module does not read; they were left out." }
    }

    # ---- the commands of the MDM server ----
    $refused = New-Object 'System.Collections.Generic.List[object]'
    $log = $null
    $logRead = Read-ITMacText -Session $Session -Path 'logs/mdm-commands.log' -Request '/Library/Logs/MCXTools.log, the lines about profiles and apps'
    & $source 'Setup:MdmLog' $logRead
    if ($sources['Setup:MdmLog'].Present) {
        $known = [string[]]@(Get-ITPropertyList (Get-ITPropertyValue $catalog 'answers') 'known')
        $log = Read-ITMacMdmLog -Text ([string]$logRead.Text) -TimeZone $(if ($null -ne $Session.TimeZone) { $Session.TimeZone.Info }) -KnownAnswer $known
        $sources['Setup:MdmLog'].FirstUtc = $log.FirstUtc
        $sources['Setup:MdmLog'].LastUtc = $log.LastUtc
        foreach ($text in $log.Warnings) { Add-ITFactProblem -List $problems -Area 'Setup' -Source $logRead.Path -Message $text }
        if ($log.Unrecognised.Count) { Add-ITFactProblem -List $problems -Area 'Setup' -Source $logRead.Path -Kind Unrecognised -Message "The Mac answered a command with a word this module does not know: $(@($log.Unrecognised | Select-Object -First 5 | ForEach-Object { "'$(Format-ITFoundValue $_ 60)'" }) -join ', ')" }
        if ($log.Unread) { Add-ITFactProblem -List $problems -Area 'Setup' -Source $logRead.Path -Kind Unrecognised -Message "$($log.Unread) line(s) are not in a form this module knows, or belong to no command; they were left out." }
        $groups = [ordered]@{}
        foreach ($command in $log.Commands) {
            if ($command.Command -cne 'InstallProfile') { continue }
            # Without the line that names the profile, the command is known by its own ID only.
            $key = "$($command.Scope)|$(if ($command.Identifier) { $command.Identifier } else { "command $($command.Id)" })"
            $group = $groups[$key]
            if ($null -eq $group) { $group = [pscustomobject]@{ Key = $key; Errors = (New-Object 'System.Collections.Generic.List[object]'); Accepted = $null }; $groups[$key] = $group }
            if ($command.Answer -cin 'Error', 'CommandFormatError') { $group.Errors.Add($command); $group.Accepted = $null }
            elseif ($command.Answer -ceq 'Acknowledged' -and $group.Errors.Count) { $group.Accepted = $command }
        }
        foreach ($key in $groups.Keys) {
            $group = $groups[$key]
            if ($group.Errors.Count -eq 0) { continue }
            $firstError = $group.Errors[0]
            $lastError = $group.Errors[$group.Errors.Count - 1]
            $there = $installedBy[$key]
            $newer = $null -ne $there -and $null -ne $there.InstalledUtc -and $null -ne $lastError.TimeUtc -and $there.InstalledUtc -gt $lastError.TimeUtc
            $inSetup = $null -ne $windowEnd -and $null -ne $firstError.TimeUtc -and $firstError.TimeUtc -ge (Add-ITTimeSpan -Time $start -Minutes -5) -and $firstError.TimeUtc -le $windowEnd
            $refused.Add([pscustomobject]@{
                    Key            = $key
                    Name           = $(if ($lastError.Name) { $lastError.Name } else { "(name not in the log, command $($lastError.Id))" })
                    Identifier     = $lastError.Identifier
                    Scope          = $lastError.Scope
                    Count          = $group.Errors.Count
                    FirstUtc       = $firstError.TimeUtc
                    LastUtc        = $lastError.TimeUtc
                    Code           = $lastError.Code
                    Reason         = $lastError.Reason
                    InSetup        = $inSetup
                    Mended         = ($null -ne $group.Accepted -or $newer)
                    ProfilesRead   = $profilesRead
                    InstalledUtc   = $(if ($null -ne $there) { $there.InstalledUtc })
                    Installed      = ($null -ne $there)
                    First          = $firstError
                    Last           = $lastError
                    Accepted       = $group.Accepted
                })
        }
    }

    $result = [pscustomobject]@{
        EnrolledUtc = $enrolled; FinishedUtc = $finished; Order = $order; WindowEndUtc = $windowEnd; AppsEndUtc = $appsEnd; AppHours = $hours
        Management = $management; Profiles = $profiles.ToArray(); Installs = $installs.ToArray(); FirstOf = $firstOf; History = $history; Refused = $refused.ToArray(); Log = $log
        Sources = $sources; Problems = $problems.ToArray()
    }
    $Session.Cache['MacSetupEvidence'] = $result
    $result
}

function Register-ITMacSetupSource {
    <#
    .SYNOPSIS
        Puts the records of a Mac's enrollment and setup into the session as sources ('Setup:Profiles', 'Setup:Assistant', 'Setup:Installs',
        'Setup:MdmLog'), so the flow engine reads them as it reads the agent log.
    .DESCRIPTION
        A log record's message is its lines as written, the error first. The other three files hold values, not lines: their message is a sentence made of the
        value, in the form the patterns of IssueFlowsMac.json (mset.*) read, and SourceFile and Record say where the value is. Only
        what belongs to the setup becomes a record: the profiles installed at collection, the end of Setup Assistant, the apps first
        installed within the window, and the Mac's answers about profiles. Done once for a session.
    .OUTPUTS
        The names registered.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Changes the in-memory session only.')]
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Session)
    $done = $null
    if ($Session.Cache.TryGetValue('MacSetupSources', [ref] $done)) { return $done }
    $evidence = Get-ITMacSetupEvidence -Session $Session
    $zone = $(if ($null -ne $Session.TimeZone) { $Session.TimeZone.Info })
    $make = {
        param([string] $Name, [int] $Record, $Utc, [string] $Original, [string] $Message, [string] $Severity = 'Information', $Local, [string] $Basis = 'Utc')
        if ($null -eq $Local -and $Utc -is [datetime] -and $null -ne $zone) { $Local = [datetime]::SpecifyKind([System.TimeZoneInfo]::ConvertTimeFromUtc($Utc, $zone), [System.DateTimeKind]::Unspecified) }
        [pscustomobject]@{
            PSTypeName = 'IntuneTroubleshooter.Event'; EventId = "$Name#$Record"; TimestampUtc = $Utc; LocalTimestamp = $Local; OriginalTimestamp = $Original; TimeBasis = $(if ($Utc -is [datetime]) { $Basis } else { 'Unknown' })
            Source = $Name; Category = 'Setup'; Operation = $null; CorrelationId = $null; ApplicationId = $null; ScriptId = $null; UserContext = $null; Severity = $Severity
            Message = $Message; SourceFile = $evidence.Sources[$Name].Path; Record = $Record; Data = @{}
        }
    }
    $records = @{ 'Setup:Profiles' = @(); 'Setup:Assistant' = @(); 'Setup:Installs' = @(); 'Setup:MdmLog' = @() }
    $records['Setup:Profiles'] = @(foreach ($entry in $evidence.Profiles) {
            if ($null -eq $entry.InstalledUtc) { continue }
            & $make 'Setup:Profiles' $entry.Record $entry.InstalledUtc $entry.DateText "$(if ($entry.Management) { 'Management profile' } else { 'Profile' }) '$($entry.Name)' ($($entry.Scope), $($entry.When)): ProfileInstallDate $($entry.DateText)"
        })
    if ($null -ne $evidence.FinishedUtc) {
        $said = @{ During = 'after the Mac enrolled'; After = 'before the Mac enrolled'; Unknown = 'and when the Mac enrolled is not known' }[$evidence.Order]
        $records['Setup:Assistant'] = @(& $make 'Setup:Assistant' 1 $evidence.FinishedUtc $evidence.FinishedUtc.ToString('yyyy-MM-dd HH:mm:ss', [cultureinfo]::InvariantCulture) "Setup Assistant finished, ${said}: /var/db/.AppleSetupDone is from that time")
    }
    $records['Setup:Installs'] = @(foreach ($entry in $evidence.Installs) {
            & $make 'Setup:Installs' $entry.Record $entry.FirstUtc $entry.FirstUtc.ToString('o') "Installed: '$($entry.Name)' by $(if ($entry.By) { $entry.By } else { 'a process not recorded' })$(if ($entry.Count -gt 1) { ", $($entry.Count) times in the first $($evidence.AppHours) hours" })"
        })
    if ($null -ne $evidence.Log) {
        $records['Setup:MdmLog'] = @(foreach ($command in $evidence.Log.Commands) {
                if ($command.Command -cne 'InstallProfile') { continue }
                # The error comes first, because evidence shows the start of a record only.
                $lines = @($command.Text -split "`n")
                $message = @(@($lines | Where-Object { $_ -match '\[ErrorChain\.' }) + @($lines | Where-Object { $_ -notmatch '\[ErrorChain\.' -and $_ -notmatch 'Processing server request' })) -join "`n"
                if (-not $message) { continue }
                & $make 'Setup:MdmLog' $command.Line $command.TimeUtc $command.Original $message $(if ($command.Answer -ceq 'Error') { 'Error' } else { 'Information' }) $command.LocalTime $command.TimeBasis
            })
    }
    # The engine takes a source for a log, so its records must come in time order. profiles.json and the install list are not written that way.
    foreach ($name in @($records.Keys)) {
        $records[$name] = @($records[$name] | Sort-Object -Property @{ Expression = { if ($_.TimestampUtc -is [datetime]) { $_.TimestampUtc } else { [datetime]::MaxValue } } }, Record)
    }
    foreach ($name in @($evidence.Sources.Keys)) {
        $from = $evidence.Sources[$name]
        $made = Add-ITSessionSource -Session $Session -Record (New-ITSourceRecord -Name $name -Kind 'Log' -Parser 'MacSetup' -Category 'Setup')
        if ($from.Present) {
            $made.Files.Add($from.Path)
            $made.Present = $true
            $made.Parsed = $true
            $made.Records = @($records[$name]).Count
            Set-ITSourcePeriod -Source $made -Events ([object[]]$records[$name])
            # A list or a log covers the time from its own first to its last record, not that of the few taken from it.
            if ($null -ne $from.FirstUtc) { $made.FirstUtc = $from.FirstUtc }
            if ($null -ne $from.LastUtc) { $made.LastUtc = $from.LastUtc }
        }
        elseif ($from.Reason) { Add-ITSourceWarning -Source $made -Text $from.Reason }
        $Session.Cache[$made.Key] = [object[]]$records[$name]
    }
    $done = [string[]]@($evidence.Sources.Keys)
    $Session.Cache['MacSetupSources'] = $done
    $done
}

function Get-ITMacSetupInstance {
    <#
    .SYNOPSIS
        The enrollment and setup of a Mac: one instance with one attempt, when the package says when the Mac enrolled.
    .DESCRIPTION
        The profiles are those installed by the end of the setup window. When the Mac refused a profile in that window and did not take it
        later, the refusals alone decide the step, so that a profile that went in after it does not hide it. The apps are tied to the setup by time
        only: nothing on the Mac says who asked for them.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Context, [Parameter(Mandatory)] $Session)
    $flow = $Context.Knowledge.FlowById['macSetup']
    if ($null -eq $flow) { return $null }
    $items = Get-ITFlowItem -Context $Context -PatternId (Get-ITMacPatternId -Context $Context -Prefix 'mset.')
    if (@($items | Where-Object { $_.PatternId -eq 'mset.enrolled' }).Count -eq 0) { return $null }
    $evidence = Get-ITMacSetupEvidence -Session $Session
    $open = @($evidence.Refused | Where-Object { $_.InSetup -and -not $_.Mended })
    $mended = @($evidence.Refused | Where-Object { $_.InSetup -and $_.Mended })
    $lines = { param($List) @(foreach ($entry in $List) { $entry.First.Line; $entry.Last.Line; if ($null -ne $entry.Accepted) { $entry.Accepted.Line } }) }
    $openLines = @(& $lines $open)
    $mendedLines = @(& $lines $mended)
    $instance = New-ITFlowInstance -Flow $flow -Key 'macSetup' -Label 'Enrollment and setup'
    $instance.Extra['Refused'] = $open
    $attempt = New-ITFlowAttempt -Instance $instance -OpenedBy @($items | Where-Object { $_.PatternId -eq 'mset.enrolled' })[0]
    foreach ($match in $items) {
        $take = switch ($match.PatternId) {
            'mset.enrolled' { $true }
            'mset.profile' { $open.Count -eq 0 -and [string]$match.Captures['when'] -ceq 'Setup' }
            { $_ -in 'mset.refused', 'mset.accepted' } { $openLines -contains $match.Record.Record -or ($open.Count -eq 0 -and $mendedLines -contains $match.Record.Record) }
            default { $true }
        }
        if ($take) { $attempt.Items.Add([pscustomobject]@{ M = $match; Link = $(if ($match.PatternId -eq 'mset.install') { 'timeOnly' } else { 'sharedId' }) }) }
    }
    $instance
}

function Format-ITMacRefusal {
    <#
    .SYNOPSIS
        Why the Mac refused a profile, in its own words, with the code: 'In the payload ... is not allowed. (NSPOSIXErrorDomain:22)'.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] $Refused)
    $code = $(if ($Refused.Code) { Format-ITFoundValue $Refused.Code 80 })
    if ($Refused.Reason) { return "$(Format-ITFoundValue $Refused.Reason 300)$(if ($code) { " ($code)" })" }
    if ($code) { return "$code, without a text" }
    'no reason'
}

function Get-ITMacSetupFinding {
    <#
    .SYNOPSIS
        MSET-001: profiles the Mac refused while it was set up and has not taken since (Get-ITMacInstanceFinding calls it).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Instance, [Parameter(Mandatory)] $Context, [Parameter(Mandatory)] $Presence)
    $refused = @($Instance.Extra['Refused'])
    $failing = $Instance.Deciding.FailingStep
    if ($Instance.Outcome -ne 'Failed' -or $null -eq $failing -or $refused.Count -eq 0) { return }
    $shown = @($refused | Select-Object -First 5)
    $list = @(foreach ($entry in $shown) { "'$(Format-ITFoundValue $entry.Name 120)' ($($entry.Count) time$(if ($entry.Count -ne 1) { 's' }), last $(Format-ITMacFindingTime $entry.LastUtc)): $(Format-ITMacRefusal -Refused $entry)" }) -join '; '
    $more = $(if ($refused.Count -gt $shown.Count) { "; and $($refused.Count - $shown.Count) more" })
    $times = Get-ITStepTime -Step $failing -Result $Instance.Deciding
    $count = 0
    foreach ($entry in $refused) { $count += $entry.Count }
    $values = @{
        what     = $(if ($refused.Count -eq 1) { "the profile '$(Format-ITFoundValue $refused[0].Name 120)'" } else { "$($refused.Count) configuration profiles" })
        listText = "$list$more"
    }
    New-ITFinding -RuleId 'MSET-001' -Context $Context -Values $values -Instance $Instance -Step $failing -Confidence $failing.Confidence -Presence $Presence -Evidence (Get-ITStepEvidence -Step $failing) -Occurrences ([Math]::Max(1, $count)) -FirstSeenUtc $times[0] -LastSeenUtc $times[1]
}

function Get-ITMacSetupPresence {
    <#
    .SYNOPSIS
        Whether the Mac still refuses these profiles: still present when the last refusal is within the window's recentDays of the end of the evidence,
        else it cannot be told, because the profile may have been changed or taken back since.
    #>
    [CmdletBinding()]
    param([AllowNull()] $LastUtc, [AllowNull()] $EvidenceEndUtc)
    $days = Get-ITMacRuleNumber -Rule (Get-ITPropertyValue (Get-ITFactCatalog -Name SetupMac) 'window') -Name 'recentDays' -Default 2
    if ($LastUtc -isnot [datetime] -or $EvidenceEndUtc -isnot [datetime]) { return [pscustomobject]@{ State = 'cannotTell'; Why = 'The time of the last refusal or the end of the evidence is not known.' } }
    if (($EvidenceEndUtc - $LastUtc).TotalDays -le $days) { return [pscustomobject]@{ State = 'stillPresent'; Why = "The Mac refused the profile last on $(Format-ITMacFindingTime $LastUtc), within $days days of the end of the evidence, and has not taken it since." } }
    [pscustomobject]@{ State = 'cannotTell'; Why = "The Mac refused the profile last on $(Format-ITMacFindingTime $LastUtc), more than $days days before the end of the evidence. It has not taken it since; the profile may have been changed or no longer be assigned." }
}

function Get-ITMacSetupFact {
    <#
    .SYNOPSIS
        Facts.Setup of a Mac: when it enrolled, which profiles and apps followed, and the profiles it refused, with the findings about
        refusals outside the setup.
    .DESCRIPTION
        From Get-ITMacSetupEvidence. A profile refused while the Mac was set up is a finding of the flow macSetup (MSET-001); any other one the
        Mac refused and has not taken since is a finding here (Id Profiles.Refused, one for each profile), so that no refusal is left unsaid
        and none is said twice.

        Text is the answer in one or two sentences. Gaps says what the package cannot show.
    .OUTPUTS
        IntuneTroubleshooter.MacSetup, with Findings and Problems.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Session)
    $catalog = Get-ITFactCatalog -Name SetupMac
    $evidence = Get-ITMacSetupEvidence -Session $Session
    $others = @($evidence.Profiles | Where-Object { -not $_.Management })
    $inSetup = @($others | Where-Object { $_.When -eq 'Setup' })
    $refused = $evidence.Refused
    $seconds = $(if ($evidence.Order -eq 'During') { [Math]::Round(($evidence.FinishedUtc - $evidence.EnrolledUtc).TotalSeconds) })
    $plural = { param([int] $Count, [string] $One, [string] $Many) "$Count $(if ($Count -eq 1) { $One } else { $Many })" }

    $text = switch ($evidence.Order) {
        'During' { 'This Mac enrolled in Setup Assistant' }
        'After' { 'This Mac enrolled after Setup Assistant had finished' }
        default { if ($null -ne $evidence.EnrolledUtc) { 'When this Mac enrolled is known; when Setup Assistant finished is not' } elseif ($null -ne $evidence.FinishedUtc) { 'When Setup Assistant finished is known; when this Mac enrolled is not' } else { 'The package does not say when this Mac enrolled or was set up' } }
    }
    if ($null -ne $evidence.EnrolledUtc -and $evidence.Sources['Setup:Profiles'].Present) { $text += ". Of the profiles installed now, $(& $plural $inSetup.Count 'was' 'were') installed during the setup$(if ($others.Count -gt $inSetup.Count) { " and $($others.Count - $inSetup.Count) later" })" }
    $text += '.'

    $gaps = New-Object 'System.Collections.Generic.List[string]'
    if ($others.Count) { $gaps.Add('The profiles are those installed at collection. One that was replaced since shows the later date, and one that was removed is not here.') }
    $logSource = $evidence.Sources['Setup:MdmLog']
    $covers = $null
    if ($logSource.Present -and $logSource.FirstUtc -is [datetime] -and $evidence.EnrolledUtc -is [datetime]) { $covers = $logSource.FirstUtc -le (Add-ITTimeSpan -Time $evidence.EnrolledUtc -Minutes 5) }
    if (-not $logSource.Present) { $gaps.Add("Whether a profile was refused is not known: $($logSource.Reason)") }
    elseif ($covers -eq $false) { $gaps.Add("macOS's log of MDM commands begins on $(Format-ITMacFindingTime $logSource.FirstUtc), after the Mac enrolled, so a profile that was refused during the setup, or tried again, does not show.") }
    elseif ($null -eq $covers) { $gaps.Add("Whether macOS's log of MDM commands goes back to the setup is not known.") }
    if (-not $evidence.Sources['Setup:Installs'].Present) { $gaps.Add("Which apps were installed first is not known: $($evidence.Sources['Setup:Installs'].Reason)") }
    elseif ($evidence.Installs.Count) { $gaps.Add('The list of what was installed holds what succeeded, and which program installed it. It does not say who asked for it, and it leaves out apps that are only copied.') }

    # ---- a finding for each profile the Mac refuses, outside the setup ----
    $words = Get-ITPropertyValue (Get-ITPropertyValue $catalog 'findings') 'refused'
    $references = @(foreach ($name in @(Get-ITPropertyList $words 'references')) {
            $item = Get-ITPropertyValue (Get-ITPropertyValue $catalog 'references') ([string]$name)
            if ($null -ne $item) { [pscustomobject]@{ title = [string]$item.title; url = [string]$item.url } }
        })
    $findings = @(foreach ($entry in $refused) {
            if ($entry.Mended -or $entry.InSetup) { continue }
            $standing = 'notKnown'
            if ($entry.ProfilesRead -and $entry.Identifier) { $standing = $(if ($entry.Installed) { 'earlierInstalled' } else { 'notInstalled' }) }
            $fill = {
                param([string] $Template)
                $Template.Replace('{standing}', [string](Get-ITPropertyValue $words $standing)).Replace('{installedText}', (Format-ITMacFindingTime $entry.InstalledUtc)).Replace('{countText}', $(if ($entry.Count -eq 1) { 'once' } else { "$($entry.Count) times" })).Replace('{firstText}', (Format-ITMacFindingTime $entry.FirstUtc)).Replace('{lastText}', (Format-ITMacFindingTime $entry.LastUtc)).Replace('{identifier}', $(if ($entry.Identifier) { Format-ITFoundValue $entry.Identifier 200 } else { 'not recorded' })).Replace('{reason}', (Format-ITMacRefusal -Refused $entry)).Replace('{name}', (Format-ITFoundValue $entry.Name 120))
            }
            [pscustomobject]@{
                PSTypeName      = 'IntuneTroubleshooter.FactFinding'
                Id              = 'Profiles.Refused'
                Category        = 'RefusedProfiles'
                Title           = & $fill ([string](Get-ITPropertyValue $words 'title'))
                Severity        = [string](Get-ITPropertyValue $words 'severity')
                Confidence      = [string](Get-ITPropertyValue $words 'confidence')
                Summary         = & $fill ([string](Get-ITPropertyValue $words 'summary'))
                Cause           = $null
                Mark            = 'Observed'
                Recommendations = [string[]]@(Get-ITPropertyList $words 'recommendations')
                References      = $references
                Evidence        = @(foreach ($command in @(if ($entry.Count -gt 1) { $entry.Last, $entry.First } else { $entry.Last })) {
                        [pscustomobject]@{
                            PSTypeName = 'IntuneTroubleshooter.Evidence'; SourceFile = $logSource.Path; Record = $command.Line; Timestamp = $command.TimeUtc; TimeBasis = $command.TimeBasis; EventId = $null; CorrelationId = $command.Id
                            Excerpt = Format-ITFoundValue $command.Text 700
                        }
                    })
                Setting         = $null
                InstanceKey     = "profileRefused|$($entry.Key)"
                Subject         = $entry.Name
                Problem         = New-ITFindingProblem ([string](Get-ITPropertyValue $words 'problem')) ([string](Get-ITPropertyValue $words 'problems'))
                ErrorCode       = $null
            }
        })

    $known = $null -ne $evidence.EnrolledUtc -or $null -ne $evidence.FinishedUtc -or $refused.Count -gt 0
    [pscustomobject]@{
        PSTypeName       = 'IntuneTroubleshooter.MacSetup'
        Evidence         = $(if (-not $known) { 'NoEvidence' } elseif (@($evidence.Sources.Values | Where-Object { -not $_.Present }).Count) { 'Partial' } else { 'Read' })
        Reason           = $(if (-not $known) { 'The package holds no management profile with an install date and no time at which Setup Assistant finished.' })
        Text             = $text
        EnrolledUtc      = $evidence.EnrolledUtc
        SetupFinishedUtc = $evidence.FinishedUtc
        Order            = $evidence.Order
        Seconds          = $seconds
        AppHours         = $evidence.AppHours
        Profiles         = [object[]]@($evidence.Profiles | Sort-Object -Property @{ Expression = { if ($null -ne $_.InstalledUtc) { $_.InstalledUtc } else { [datetime]::MaxValue } } }, Record | ForEach-Object { [pscustomobject]@{ Name = $_.Name; Identifier = $_.Identifier; Scope = $_.Scope; InstalledUtc = $_.InstalledUtc; When = $_.When; Management = $_.Management } })
        Apps             = [object[]]@($evidence.Installs | Sort-Object -Property FirstUtc, Name | ForEach-Object { [pscustomobject]@{ Name = $_.Name; Version = $_.Version; By = $_.By; FirstUtc = $_.FirstUtc; Count = $_.Count; CountAll = $_.CountAll; LastUtc = $_.LastUtc } })
        Refused          = [object[]]@($refused | ForEach-Object { [pscustomobject]@{ Key = $_.Key; Name = $_.Name; Identifier = $_.Identifier; Scope = $_.Scope; Count = $_.Count; FirstUtc = $_.FirstUtc; LastUtc = $_.LastUtc; Code = $_.Code; Reason = $_.Reason; InSetup = $_.InSetup; Mended = $_.Mended; Installed = $_.Installed; InstalledUtc = $_.InstalledUtc } })
        CommandLog       = [pscustomobject]@{ Present = $logSource.Present; Reason = $logSource.Reason; FirstUtc = $logSource.FirstUtc; LastUtc = $logSource.LastUtc; CoversSetup = $covers }
        Gaps             = [string[]]$gaps.ToArray()
        Progress         = $null
        Sources          = [object[]]@($evidence.Sources.Values | ForEach-Object { [pscustomobject]@{ Name = $_.Name; Path = $_.Path; Present = $_.Present; Reason = $_.Reason } })
        Findings         = [object[]]$findings
        Problems         = [object[]]$evidence.Problems
    }
}

function Add-ITMacSetupProgress {
    <#
    .SYNOPSIS
        How long the setup took with everything Intune asked for: Setup Assistant, the profiles, the assigned apps and Platform SSO
        (Facts.Setup.Progress).
    .DESCRIPTION
        Made after the flows, because which apps are assigned is known from the agent log only. An assigned app's first install comes from the
        list of what was installed, matched by the bundle IDs the agent writes for the app: the primary one alone is often that of a part
        inside the app. What the agent assigns is what it assigns now; the assignments of the day of the setup are recorded nowhere.

        A time that no record holds is never filled in. An app without one is in NotTimed with the reason (a DMG app is copied, which leaves no
        record), and Platform SSO that was already registered where Company Portal's log begins is Known 'ByThen'. Seconds is the time to the
        last step that has an exact time and is within assignedDays; EndLabel names it.
    .OUTPUTS
        Nothing; sets Progress on the setup facts: Seconds, EndUtc, EndLabel, Days, Settings, Assigned, NotTimed and PlatformSso.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Setup, [Parameter(Mandatory)] $Session, [AllowEmptyCollection()][object[]] $Instance = @(), [AllowEmptyCollection()][object[]] $View = @(), [AllowNull()] $PlatformSso)
    if ($Setup.EnrolledUtc -isnot [datetime]) { return }
    $start = $Setup.EnrolledUtc
    $evidence = Get-ITMacSetupEvidence -Session $Session
    $days = Get-ITMacRuleNumber -Rule (Get-ITPropertyValue (Get-ITFactCatalog -Name SetupMac) 'window') -Name 'assignedDays' -Default 30
    $limit = Add-ITTimeSpan -Time $start -Minutes (1440 * $days)

    # ---- the assigned apps, one for each name: a new assignment of the same app has a new ID ----
    $byName = [ordered]@{}
    foreach ($app in $Instance) {
        if ($null -eq $app) { continue }
        $shown = @($View | Where-Object { $_.Key -ceq $app.Key }) | Select-Object -First 1
        $name = $(if ($null -ne $shown -and $shown.Name) { [string]$shown.Name } else { [string]$app.Label })
        $entry = $byName[$name]
        if ($null -eq $entry) { $entry = [pscustomobject]@{ Name = $name; Type = $(if ($null -ne $shown) { [string]$shown.Type }); Outcome = [string]$app.Outcome; Required = $false; Intents = @(); Bundles = @{} }; $byName[$name] = $entry }
        foreach ($attempt in $app.Attempts) {
            foreach ($item in $attempt.Items) {
                $bundle = [string]$item.M.Captures['bundleId']
                if ($bundle) { $entry.Bundles[$bundle.Trim()] = $true }
                $intent = [string]$item.M.Captures['intent']
                if ($intent -and $entry.Intents -cnotcontains $intent) { $entry.Intents += $intent }
            }
        }
        if ($entry.Intents.Count -eq 0 -or $entry.Intents -ccontains 'RequiredInstall') { $entry.Required = $true }
    }
    $listRead = $evidence.Sources['Setup:Installs'].Present
    $assigned = New-Object 'System.Collections.Generic.List[object]'
    $notTimed = New-Object 'System.Collections.Generic.List[object]'
    foreach ($entry in $byName.Values) {
        if (-not $entry.Required) { $notTimed.Add([pscustomobject]@{ Name = $entry.Name; Type = $entry.Type; Outcome = $entry.Outcome; Why = "Its assignment is '$(Format-ITFoundValue ($entry.Intents -join ', ') 80)', not a required install." }); continue }
        $first = $null
        foreach ($bundle in $entry.Bundles.Keys) { $hit = $evidence.FirstOf[$bundle]; if ($null -ne $hit -and ($null -eq $first -or $hit.FirstUtc -gt $first.FirstUtc)) { $first = $hit } }
        if ($null -ne $first) { $assigned.Add([pscustomobject]@{ Name = $entry.Name; Type = $entry.Type; Outcome = $entry.Outcome; ListName = $first.Name; FirstUtc = $first.FirstUtc; Counted = ($first.FirstUtc -le $limit) }) }
        else {
            $why = $(if (-not $listRead) { 'The list of what was installed is not in the package.' } elseif ($entry.Type -ceq 'DMG') { 'A DMG app is copied to the Mac, which macOS does not record as an install.' } else { 'The list of what was installed has no entry with one of its bundle IDs.' })
            $notTimed.Add([pscustomobject]@{ Name = $entry.Name; Type = $entry.Type; Outcome = $entry.Outcome; Why = $why })
        }
    }

    # ---- Platform SSO ----
    $sso = [pscustomobject]@{ Known = 'NotKnown'; Utc = $null; AfterUtc = $null; Text = 'Whether Platform SSO is assigned, and when the Mac was registered with it, is not known.'; EndedUtc = $null; EndedAs = $null; Counted = $false }
    if ($null -ne $PlatformSso) {
        $log = Get-ITPropertyValue $PlatformSso 'PortalLog'
        $policy = Get-ITPropertyValue $log 'Policy'
        $wanted = (Get-ITPropertyValue $PlatformSso 'Asked') -eq $true -or ($null -ne $policy -and (Get-ITPropertyValue $policy 'Assigned') -eq $true)
        $now = [string](Get-ITPropertyValue (Get-ITPropertyValue $PlatformSso 'Device') 'State')
        $before = $null
        $registered = $null
        foreach ($run in @(Get-ITPropertyList $log 'History')) {
            if ($null -eq $run -or $run.LastUtc -lt $start) { continue }
            if ($null -eq $registered) { if ($run.State -ceq 'Registered') { $registered = $run } else { $before = $run }; continue }
            if ($run.State -ceq 'Registered') { $sso.EndedUtc = $null; $sso.EndedAs = $null }
            elseif ($null -eq $sso.EndedUtc) { $sso.EndedUtc = $run.FirstUtc; $sso.EndedAs = [string]$run.Text }
        }
        if ($null -ne $registered) {
            $sso.Utc = $(if ($registered.FirstUtc -lt $start) { $start } else { $registered.FirstUtc })
            if ($null -ne $before) {
                $sso.Known = 'Seen'
                $sso.AfterUtc = $before.LastUtc
                $sso.Counted = $sso.Utc -le $limit
                $sso.Text = "Company Portal's log first shows the Mac as registered on $(Format-ITMacFindingTime $sso.Utc); its check before that, on $(Format-ITMacFindingTime $before.LastUtc), did not."
            }
            else {
                $sso.Known = 'ByThen'
                $sso.Text = "Company Portal's log already shows the Mac as registered where it begins, on $(Format-ITMacFindingTime $sso.Utc), so it was registered by then at the latest."
            }
        }
        elseif ($now -ceq 'Registered') { $sso.Known = 'NoTime'; $sso.Text = 'The Mac is registered. When it was registered is not in the package.' }
        elseif ($wanted) { $sso.Known = 'Never'; $sso.Text = 'Platform SSO is assigned, and no record shows the Mac as registered.' }
        elseif ((Get-ITPropertyValue $PlatformSso 'Asked') -eq $false) { $sso.Known = 'NotAssigned'; $sso.Text = 'No installed profile asks for Platform SSO, and no record says that it is assigned.' }
        if ($null -ne $sso.EndedUtc) { $sso.Text += " The registration did not last: from $(Format-ITMacFindingTime $sso.EndedUtc) the status is '$(Format-ITFoundValue $sso.EndedAs 80)'." }
    }

    # ---- the last step with an exact time ----
    $settings = @($evidence.Profiles | Where-Object { -not $_.Management -and $_.When -eq 'Setup' } | Sort-Object InstalledUtc)
    $steps = @(
        if ($Setup.Order -eq 'During') { [pscustomobject]@{ Utc = $Setup.SetupFinishedUtc; Label = 'the end of Setup Assistant' } }
        if ($settings.Count) { [pscustomobject]@{ Utc = $settings[-1].InstalledUtc; Label = "the last profile of the setup, $($settings[-1].Name)" } }
        foreach ($entry in $assigned) { if ($entry.Counted) { [pscustomobject]@{ Utc = $entry.FirstUtc; Label = "the last assigned app with a recorded install, $($entry.Name)" } } }
        if ($sso.Counted) { [pscustomobject]@{ Utc = $sso.Utc; Label = 'the registration with Platform SSO' } }
    )
    $end = @($steps | Sort-Object Utc) | Select-Object -Last 1
    $Setup.Progress = [pscustomobject]@{
        PSTypeName  = 'IntuneTroubleshooter.MacSetupProgress'
        Seconds     = $(if ($null -ne $end) { [Math]::Round(($end.Utc - $start).TotalSeconds) })
        EndUtc      = $(if ($null -ne $end) { $end.Utc })
        EndLabel    = $(if ($null -ne $end) { $end.Label })
        Days        = $days
        Settings    = [pscustomobject]@{ Count = $settings.Count; FirstUtc = $(if ($settings.Count) { $settings[0].InstalledUtc }); LastUtc = $(if ($settings.Count) { $settings[-1].InstalledUtc }); Later = @($evidence.Profiles | Where-Object { -not $_.Management -and $_.When -eq 'Later' }).Count }
        AppsKnown   = ($Instance.Count -gt 0)
        Assigned    = [object[]]@($assigned | Sort-Object FirstUtc, Name)
        NotTimed    = [object[]]@($notTimed | Sort-Object Name)
        PlatformSso = $sso
    }
}
