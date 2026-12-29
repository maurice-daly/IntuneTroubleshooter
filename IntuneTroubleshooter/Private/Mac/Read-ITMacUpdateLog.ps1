function ConvertTo-ITMacVersion {
    <#
    .SYNOPSIS
        A version of macOS as this module compares it: '27' becomes '27.0', '27.0.1' and '26.3 (a)' stay as they are.
        Nothing for text that is not a version, such as a placeholder that was never replaced.
    .DESCRIPTION
        macOS writes its first release of a year both ways ('macOS 27' in its list of installed updates, 27.0 in the
        update's product key and in the build it starts with), so the two must be one key. [0-9], not \d: \d also matches
        the digits of other scripts, which the comparison of two versions could not read.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()][AllowEmptyString()][string] $Text)
    if ($Text -notmatch '^\s*(?<number>[0-9]{1,4}(?:\.[0-9]{1,5}){0,3})(?<extra> \([a-z]\))?\s*$') { return }
    $number = $Matches['number']
    $extra = $Matches['extra']
    if ($number -notmatch '\.') { $number = "$number.0" }
    "$number$extra"
}

function Compare-ITMacVersion {
    <#
    .SYNOPSIS
        -1, 0 or 1 when the first version of macOS is older than, the same as or newer than the second; nothing when
        one of them is not a version this module can read, so that the caller never takes "not known" for "older".
    #>
    [CmdletBinding()]
    param([AllowNull()][AllowEmptyString()][string] $First, [AllowNull()][AllowEmptyString()][string] $Second)
    $a = ConvertTo-ITMacVersion $First
    $b = ConvertTo-ITMacVersion $Second
    if (-not $a -or -not $b) { return }
    $partsA = $a -split ' ', 2
    $partsB = $b -split ' ', 2
    $numbersA = [int[]]($partsA[0] -split '\.')
    $numbersB = [int[]]($partsB[0] -split '\.')
    for ($i = 0; $i -lt [Math]::Max($numbersA.Count, $numbersB.Count); $i++) {
        $left = $(if ($i -lt $numbersA.Count) { $numbersA[$i] } else { 0 })
        $right = $(if ($i -lt $numbersB.Count) { $numbersB[$i] } else { 0 })
        if ($left -ne $right) { return $(if ($left -lt $right) { -1 } else { 1 }) }
    }
    # 26.3 (a) is a rapid response on top of 26.3.
    $extraA = $(if ($partsA.Count -gt 1) { $partsA[1] } else { '' })
    $extraB = $(if ($partsB.Count -gt 1) { $partsB[1] } else { '' })
    [Math]::Sign([string]::CompareOrdinal($extraA, $extraB))
}

function Get-ITMacRunningVersion {
    <#
    .SYNOPSIS
        The version and build of macOS the Mac ran when the package was collected, from commands/sw_vers.txt; both are
        empty, with Reason, when the package does not show them.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Session)
    $read = Read-ITMacText -Session $Session -Path 'commands/sw_vers.txt' -Request 'sw_vers'
    $result = [pscustomobject]@{ Version = $null; Build = $null; Path = $read.Path; Reason = $null }
    if ($read.Error) { $result.Reason = "$($read.Path) could not be read: $($read.Error)"; return $result }
    if (-not $read.Found) { $result.Reason = $read.Reason; return $result }
    $version = $null
    $extra = $null
    foreach ($line in ($read.Text -split "`r?`n")) {
        if ($line -match '^ProductVersion:\s*(.+?)\s*$') { $version = $Matches[1] }
        elseif ($line -match '^ProductVersionExtra:\s*(.+?)\s*$') { $extra = $Matches[1] }
        elseif ($line -match '^BuildVersion:\s*(\w+)\s*$') { $result.Build = $Matches[1] }
    }
    if ($extra) { $version = "$version $extra" }
    $result.Version = ConvertTo-ITMacVersion $version
    if (-not $result.Version) { $result.Reason = $(if ($version) { "$($read.Path) has the version '$(Format-ITFoundValue $version 60)', which this module does not read." } else { "$($read.Path) has no line with the version of macOS." }) }
    $result
}

function New-ITMacUpdateEvent {
    <#
    .SYNOPSIS
        One record about updates of macOS as an event of the kind every log reader gives.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Creates an in-memory object only.')]
    [CmdletBinding()]
    param([Parameter(Mandatory)][string] $Source, [string] $EventId, $Utc, $Local, [string] $Original, [string] $TimeBasis = 'Utc', [string] $Message, [string] $SourceFile, $Record, [string] $Process)
    [pscustomobject]@{
        PSTypeName        = 'IntuneTroubleshooter.Event'
        EventId           = $EventId
        TimestampUtc      = $Utc
        LocalTimestamp    = $Local
        OriginalTimestamp = $Original
        TimeBasis         = $TimeBasis
        Source            = $Source
        Category          = 'Update'
        Operation         = $null
        CorrelationId     = $null
        ApplicationId     = $null
        ScriptId          = $null
        UserContext       = $null
        Severity          = 'Unknown'
        Message           = $Message
        SourceFile        = $SourceFile
        Record            = $Record
        Data              = @{ Process = $Process; Thread = $null }
    }
}

function Read-ITMacUpdateLog {
    <#
    .SYNOPSIS
        Reads the lines of a Mac's /var/log/install.log that are about updates of macOS into normalised events.
    .DESCRIPTION
        A line is a time with its offset from UTC, the Mac's name (left out by the collector's extract), a process with
        its number, and the message:
            2026-10-05 23:02:05+01 Software Update[42439]: SUOSUPostLogoutInstallOperation: Applied MSU update
        The offset is in the line, so the UTC time is certain. The form is as seen on a Mac with macOS 26.5 to 27.2.1;
        Apple does not document it.

        The log also holds every other installer's lines. Only the processes of software update and the forms the flow
        data reads become events; the other lines are counted in Other, not as malformed. The key, address and company
        name of a declaration and the ID of an update's descriptor are left out of the message, as the collector's
        extract leaves them out: they name the tenant's policy, and no step needs them.
    .OUTPUTS
        An object with Events, Other, Malformed (a line of one of these processes with a time that is not one) and Error.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyString()][string] $Text,
        [string] $Source = 'Update:SoftwareUpdate',
        [string] $SourceFile,
        [System.TimeZoneInfo] $TimeZone,
        [ValidateRange(200, 100000)][int] $MaxMessageChars = 1000
    )
    $result = [pscustomobject]@{ Events = @(); Other = 0; Malformed = 0; Error = $null }
    $events = New-Object 'System.Collections.Generic.List[object]'
    $options = [System.Text.RegularExpressions.RegexOptions]'Compiled, CultureInvariant'
    $head = New-Object System.Text.RegularExpressions.Regex('^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})([+-])([0-9]{2})([0-9]{2})? (?:\S+ )?(softwareupdated|SoftwareUpdateSubscriber|Software Update|SoftwareUpdateSettingsExtension)\[\d+\]: ?(.*)$', $options)
    $about = New-Object System.Text.RegularExpressions.Regex('SUOSU|PrimaryDescriptor: SUMacControllerDescriptor|Starting with build |^Previous System Version : ', $options)
    $culture = [System.Globalization.CultureInfo]::InvariantCulture
    $number = 0
    try {
        $reader = New-Object System.IO.StringReader($Text)
        while ($true) {
            $line = $reader.ReadLine()
            if ($null -eq $line) { break }
            $number++
            if ($line.Length -eq 0) { continue }
            $found = $head.Match($line)
            if (-not $found.Success) { $result.Other++; continue }
            $message = $found.Groups[6].Value
            if (-not $about.IsMatch($message)) { $result.Other++; continue }
            $written = [datetime]::MinValue
            if (-not [datetime]::TryParseExact($found.Groups[1].Value, 'yyyy-MM-dd HH:mm:ss', $culture, [System.Globalization.DateTimeStyles]::None, [ref] $written)) { $result.Malformed++; continue }
            $minutes = 60 * [int]$found.Groups[3].Value + $(if ($found.Groups[4].Success) { [int]$found.Groups[4].Value } else { 0 })
            if ($found.Groups[2].Value -eq '-') { $minutes = -$minutes }
            # In year 1 or 9999 the offset can take the time out of the calendar: it is then no time, as above.
            $ticks = $written.Ticks - [long]$minutes * [timespan]::TicksPerMinute
            if ($ticks -lt 0 -or $ticks -gt [datetime]::MaxValue.Ticks) { $result.Malformed++; continue }
            $utc = [datetime]::new($ticks, [System.DateTimeKind]::Utc)
            $message = $message -creplace '(DeclarationKey|DetailsURL|companyName):[^|)]*\|', '$1:(left out)|' -creplace 'UUID:[0-9A-Fa-f-]{36}', 'UUID:(left out)' -creplace ' UserInfo=.*$', '' -creplace '>\(Title:[^>]*?\)(?= is already)', '>'
            if ($message.Length -gt $MaxMessageChars) { $message = $message.Substring(0, $MaxMessageChars) }
            $local = $(if ($null -ne $TimeZone) { [datetime]::SpecifyKind([System.TimeZoneInfo]::ConvertTimeFromUtc($utc, $TimeZone), [System.DateTimeKind]::Unspecified) } else { $written })
            $events.Add((New-ITMacUpdateEvent -Source $Source -EventId "$Source#$number" -Utc $utc -Local $local -Original "$($found.Groups[1].Value)$($found.Groups[2].Value)$($found.Groups[3].Value)$($found.Groups[4].Value)" -Message $message -SourceFile $SourceFile -Record $number -Process $found.Groups[5].Value))
        }
    }
    catch { $result.Error = "The lines about updates could not be read: $(Format-ITFoundValue $_.Exception.GetBaseException().Message 300)" }
    $result.Events = $events.ToArray()
    $result
}

function Read-ITMacUpdateHistoryText {
    <#
    .SYNOPSIS
        Reads the table 'softwareupdate --history' prints: Name, Version, the date as written, and the UTC time when the
        table itself proves in which order day and month are written.
    .DESCRIPTION
        The date follows the region of the account that asked: the same Mac wrote 09/21/2026 for root and 21/09/2026 for
        its user. The order is proven only when a row has a number above 12 in one place and no row has one in the
        other. Otherwise the dates stay as written, without a UTC time: they are never guessed. The times are the Mac's
        local time.
    .OUTPUTS
        An object with Rows (Name, Version, Written, Utc, TimeBasis), Order (MonthFirst, DayFirst or Unknown) and Odd (lines in
        no known form).
    #>
    [CmdletBinding()]
    param([AllowNull()][AllowEmptyString()][string] $Text, [System.TimeZoneInfo] $TimeZone)
    $rows = New-Object 'System.Collections.Generic.List[object]'
    $result = [pscustomobject]@{ Rows = @(); Order = 'Unknown'; Odd = 0 }
    $firstOver = $false
    $secondOver = $false
    foreach ($line in ([string]$Text -split "`r?`n")) {
        if (-not $line.Trim() -or $line -match '^Display Name\s' -or $line -match '^-{3,}') { continue }
        if ($line -notmatch '^(?<name>\S.*?)\s{2,}(?<version>\S+(?: \([a-z]\))?)\s+(?<date>(?<a>[0-9]{1,2})/(?<b>[0-9]{1,2})/(?<year>\d{4}), (?<time>\d{2}:\d{2}:\d{2}))\s*$') { $result.Odd++; continue }
        $a = [int]$Matches['a']
        $b = [int]$Matches['b']
        if ($a -gt 12) { $firstOver = $true }
        if ($b -gt 12) { $secondOver = $true }
        $rows.Add([pscustomobject]@{ Name = $Matches['name']; Version = $Matches['version']; Written = $Matches['date']; Utc = $null; TimeBasis = 'Unknown'; A = $a; B = $b; Rest = "$($Matches['year']) $($Matches['time'])" })
    }
    if ($firstOver -and -not $secondOver) { $result.Order = 'DayFirst' } elseif ($secondOver -and -not $firstOver) { $result.Order = 'MonthFirst' }
    if ($result.Order -ne 'Unknown' -and $null -ne $TimeZone) {
        foreach ($row in $rows) {
            $month = $(if ($result.Order -eq 'DayFirst') { $row.B } else { $row.A })
            $day = $(if ($result.Order -eq 'DayFirst') { $row.A } else { $row.B })
            $local = [datetime]::MinValue
            if (-not [datetime]::TryParseExact("$month $day $($row.Rest)", 'M d yyyy HH:mm:ss', [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::None, [ref] $local)) { continue }
            $converted = ConvertTo-ITUtcTime -LocalTime $local -TimeZone $TimeZone
            $row.Utc = $converted.Utc
            $row.TimeBasis = $converted.TimeBasis
        }
    }
    $result.Rows = [object[]]@($rows | Select-Object Name, Version, Written, Utc, TimeBasis)
    $result
}

function Get-ITMacUpdateHistory {
    <#
    .SYNOPSIS
        Every update the Mac's own lists say was installed, oldest first, each with its UTC time where that is certain.
    .DESCRIPTION
        From commands/update-journal.json (macOS's own list, the one 'softwareupdate --history' prints, with UTC times).
        A package of an older collector has only the printed table, commands/update-history.txt
        (Read-ITMacUpdateHistoryText). Read once for a session.
    .OUTPUTS
        An object with Entries (Name, Version, Build, MacOS, Utc, Written, TimeBasis, SourceFile, Record), Source, Read
        (whether a list was read), Reason and Problems (texts).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Session)
    $done = $null
    if ($Session.Cache.TryGetValue('MacUpdateHistory', [ref] $done)) { return $done }
    $entries = New-Object 'System.Collections.Generic.List[object]'
    $problems = New-Object 'System.Collections.Generic.List[string]'
    $result = [pscustomobject]@{ Entries = @(); Source = $null; Read = $false; Reason = $null; Problems = @() }
    $journal = Read-ITMacJson -Session $Session -Path 'commands/update-journal.json' -Request '/private/var/db/softwareupdate/journal.plist'
    $result.Source = $journal.Path
    $list = $(if ($null -ne $journal.Data) { Get-ITPropertyValue $journal.Data 'entries' })
    if ($journal.Error) { $problems.Add("$($journal.Path) could not be read: $($journal.Error)") }
    elseif ($journal.Found -and $list -isnot [System.Collections.IList]) { $problems.Add("$($journal.Path) has no list of updates in the form this module reads.") }
    elseif ($journal.Found) {
        $result.Read = $true
        $number = 0
        foreach ($item in $list) {
            $number++
            $title = [string](Get-ITPropertyValue $item 'title')
            $written = [string](Get-ITPropertyValue $item 'date')
            $utc = ConvertTo-ITUtcValue $written
            if ($null -eq $utc) { $problems.Add("$($journal.Path), entry ${number}: '$(Format-ITFoundValue $written 60)' is not a time.") }
            # The collector writes true or false. Without it nothing says whether the entry is macOS or an app of Apple.
            $isMacOS = Get-ITPropertyValue $item 'macOS'
            if ($isMacOS -isnot [bool]) { $problems.Add("$($journal.Path), entry ${number}: whether '$(Format-ITFoundValue $title 100)' is an update of macOS is not recorded ('$(Format-ITFoundValue $isMacOS 60)'), so it is not taken for one.") }
            $build = $(if ([string](Get-ITPropertyValue $item 'product') -cmatch '^MSU_UPDATE_([^_]+)_') { $Matches[1] })
            $entries.Add([pscustomobject]@{ Name = $(if ($title) { $title } else { '(no name)' }); Version = [string](Get-ITPropertyValue $item 'version'); Build = $build; MacOS = ($isMacOS -is [bool] -and $isMacOS); Utc = $utc; Written = $written; TimeBasis = $(if ($null -ne $utc) { 'Utc' } else { 'Unknown' }); SourceFile = $journal.Path; Record = $number })
        }
    }
    if (-not $result.Read) {
        $table = Read-ITMacText -Session $Session -Path 'commands/update-history.txt' -Request 'softwareupdate --history'
        if ($table.Error) { $problems.Add("$($table.Path) could not be read: $($table.Error)") }
        elseif ($table.Found) {
            $parsed = Read-ITMacUpdateHistoryText -Text $table.Text -TimeZone $(if ($null -ne $Session.TimeZone) { $Session.TimeZone.Info })
            $result.Source = $table.Path
            $result.Read = $true
            if ($parsed.Odd) { $problems.Add("$($table.Path): $($parsed.Odd) line(s) are not in a form this module reads, and were left out.") }
            if ($parsed.Order -eq 'Unknown' -and $parsed.Rows.Count) { $problems.Add("$($table.Path): the dates do not prove whether the day or the month comes first, so they are shown as written and are not used as times.") }
            $number = 0
            foreach ($row in $parsed.Rows) {
                $number++
                $entries.Add([pscustomobject]@{ Name = $row.Name; Version = $row.Version; Build = $null; MacOS = ($row.Name -cmatch '^macOS\b'); Utc = $row.Utc; Written = $row.Written; TimeBasis = $row.TimeBasis; SourceFile = $table.Path; Record = $number })
            }
        }
        else { $result.Reason = $table.Reason }
    }
    # The flow of updates knows an update by its name and version. One it cannot follow is said, never just left out.
    $odd = @($entries | Where-Object { $_.MacOS -and ($_.Name -cnotmatch '^macOS\b' -or -not (ConvertTo-ITMacVersion $_.Version)) })
    if ($odd.Count) { $problems.Add("$($result.Source): $($odd.Count) update(s) of macOS have a name or version this module does not read, so they are not followed; the first: '$(Format-ITFoundValue $odd[0].Name 100)', version '$(Format-ITFoundValue $odd[0].Version 60)'.") }
    # Sort-Object is not stable on Windows PowerShell 5.1, so the place in the list is a key too.
    $result.Entries = [object[]]@($entries | Sort-Object -Property @{ Expression = { if ($null -ne $_.Utc) { $_.Utc } else { [datetime]::MinValue } } }, Record)
    $result.Problems = $problems.ToArray()
    $Session.Cache['MacUpdateHistory'] = $result
    $result
}

function Get-ITMacUpdateDeclaration {
    <#
    .SYNOPSIS
        The versions of macOS that declarations of the MDM server ask for, each with its enforced time in UTC, and
        whether the Mac was past it when the package was collected.
    .DESCRIPTION
        Active holds what macOS kept as its current declarations (commands/update-declarations.json), one snapshot at
        collection. The enforced time is written without an offset: it is the Mac's local time, so it is converted with
        the Mac's time zone, and stays unconverted (DeadlineUtc empty) when that zone is not known.

        A package of an older collector has no such file. Then the last declaration the log shows for the newest
        version is given, with FromLog true: it may have been taken back since, so it proves less.

        Overdue is true only when the version is newer than the one that runs and the enforced time is more than one
        hour before the collection: macOS installs within the hour after the time (Apple, Install and enforce software
        updates; Microsoft names one hour after the Mac is turned on). It is empty when one of these is not known.
    .OUTPUTS
        An object with Active (Version, Build, LocalText, DeadlineUtc, FromLog, Reached, Overdue, SourceFile), Ended (versions macOS
        lists as invalid now), Settings, Read, Path, Reason and Error.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Session)
    $done = $null
    if ($Session.Cache.TryGetValue('MacUpdateDeclarations', [ref] $done)) { return $done }
    $file = Read-ITMacJson -Session $Session -Path 'commands/update-declarations.json' -Request '/private/var/db/softwareupdate/SoftwareUpdateDDMStatePersistence.plist'
    $result = [pscustomobject]@{ Active = @(); Ended = [string[]]@(); Settings = $null; Read = $false; Path = $file.Path; Reason = $file.Reason; Error = $file.Error }
    $now = (Get-ITMacRunningVersion -Session $Session).Version
    $zone = $(if ($null -ne $Session.TimeZone) { $Session.TimeZone.Info })
    $collected = $Session.CollectedAtUtc
    $make = {
        param([string] $Version, [string] $Build, [string] $LocalText, [bool] $FromLog, [string] $SourceFile)
        $deadline = $null
        $local = [datetime]::MinValue
        if ([datetime]::TryParseExact($LocalText, 'yyyy-MM-ddTHH:mm:ss', [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::None, [ref] $local)) { $deadline = (ConvertTo-ITUtcTime -LocalTime $local -TimeZone $zone).Utc }
        $compared = Compare-ITMacVersion $now $Version
        $reached = $(if ($null -ne $compared) { $compared -ge 0 })
        $overdue = $null
        if ($reached -eq $true) { $overdue = $false }
        elseif ($reached -eq $false -and $deadline -is [datetime] -and $collected -is [datetime]) { $overdue = ($collected - $deadline).TotalMinutes -gt 60 }
        [pscustomobject]@{ Version = $Version; Build = $Build; LocalText = $LocalText; DeadlineUtc = $deadline; FromLog = $FromLog; Reached = $reached; Overdue = $overdue; SourceFile = $SourceFile }
    }
    if ($null -ne $file.Data) {
        if ((Get-ITPropertyValue $file.Data 'recognised') -ne $true) { $result.Error = 'It holds no list of declarations in the form this module knows.' }
        else {
            $result.Read = $true
            $active = Get-ITPropertyValue $file.Data 'active'
            # The collector writes a list, empty when no declaration is in force. Anything else is not read as "none".
            if ($active -isnot [System.Collections.IList] -or @($active | Where-Object { $_ -isnot [System.Management.Automation.PSCustomObject] }).Count) {
                $result.Read = $false
                $result.Error = 'Its list of declarations in force is not in the form this module reads, so which are in force is not fully known.'
            }
            $result.Active = [object[]]@(foreach ($item in $active) { if ($item -is [System.Management.Automation.PSCustomObject]) { & $make ([string](Get-ITPropertyValue $item 'version')) ([string](Get-ITPropertyValue $item 'build')) ([string](Get-ITPropertyValue $item 'localTime')) $false $file.Path } })
            $ended = Get-ITPropertyValue $file.Data 'invalid'
            $result.Ended = [string[]]@(foreach ($item in $ended) { if ($null -ne $item) { [string](Get-ITPropertyValue $item 'version') } })
            $result.Settings = Get-ITPropertyValue $file.Data 'settings'
        }
    }
    if (-not $result.Read -and $result.Active.Count -eq 0) {
        $null = Register-ITMacUpdateSource -Session $Session
        $latest = $null
        $records = Get-ITSourceData -Session $Session -Name 'Update:SoftwareUpdate'
        foreach ($record in $records) {
            if ($record.Message -cnotmatch 'Scheduling update with declaration: .*?EnforcedInstallDate:(?<time>[^|]*)\|(?:[^|]*\|)*?VersionString:(?<version>\d[^|]*)\|') { continue }
            $entry = [pscustomobject]@{ Version = $Matches['version']; Time = $Matches['time']; File = $record.SourceFile }
            if ($null -eq $latest -or (Compare-ITMacVersion $entry.Version $latest.Version) -ge 0) { $latest = $entry }
        }
        if ($null -ne $latest) { $result.Active = [object[]]@(& $make $latest.Version '' $latest.Time $true $latest.File) }
    }
    $Session.Cache['MacUpdateDeclarations'] = $result
    $result
}

function Register-ITMacUpdateSource {
    <#
    .SYNOPSIS
        Puts what a Mac package holds about updates of macOS into the session as two sources, so the flow engine reads
        them as it reads the agent's log: 'Update:SoftwareUpdate' (the lines of /var/log/install.log) and
        'Update:History' (the lists macOS keeps).
    .DESCRIPTION
        Update:SoftwareUpdate is the collector's extract, logs/software-update.log, which reaches back weeks. A package
        of an older collector has only the last 5 MB of the whole log, logs/install.log: then that is read, and a
        warning says that it reaches less far back.

        Update:History has one record for each entry of three lists, with a message this module writes from it: the
        updates macOS lists as installed (Get-ITMacUpdateHistory), the entries of InstallHistory.plist that
        softwareupdated wrote for macOS, and when macOS first offered an update. The version that runs is a record too. It is
        what the Mac answered at collection and has no time of its own, so that it is never read as when the update
        came. Each names the file it is from.

        A source without a file is registered as absent with the collector's reason in Warnings, so asking for it is
        not an error. Done once for a session.
    .OUTPUTS
        The names registered.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Changes the in-memory session only.')]
    [CmdletBinding()]
    [OutputType([string[]])]
    param([Parameter(Mandatory)] $Session)
    $names = [string[]]@('Update:SoftwareUpdate', 'Update:History')
    if ($Session.Cache.ContainsKey('MacUpdateSources')) { return $names }
    $zone = $(if ($null -ne $Session.TimeZone) { $Session.TimeZone.Info })

    # ---- the log ----
    $source = Add-ITSessionSource -Session $Session -Record (New-ITSourceRecord -Name $names[0] -Kind 'Log' -Parser 'MacUpdateLog' -Category 'Update')
    $read = Read-ITMacText -Session $Session -Path 'logs/software-update.log' -Request '/var/log/install.log, the lines about updates of macOS' -MaxBytes 16MB
    $extract = $read.Found
    if (-not $extract) {
        $why = [string]$read.Reason
        $read = Read-ITMacText -Session $Session -Path 'logs/install.log' -Request '/var/log/install.log, its last 5 MB' -MaxBytes 16MB
        if (-not $read.Found) { Add-ITSourceWarning -Source $source -Text $why }
    }
    $records = @()
    if ($read.Found) {
        $source.Files.Add($read.Path)
        $source.Present = $true
        $source.Parsed = $true
        if ($read.Error) { $source.Errors.Add("$($read.Path): $($read.Error)") }
        else {
            $parsed = Read-ITMacUpdateLog -Text ([string]$read.Text) -Source $names[0] -SourceFile $read.Path -TimeZone $zone
            if ($parsed.Error) { $source.Errors.Add("$($read.Path): $($parsed.Error)") }
            if ($parsed.Malformed) { Add-ITSourceWarning -Source $source -Text "$($read.Path): $($parsed.Malformed) line(s) have a time that is not one, and were left out." }
            if ($extract -and $parsed.Other) { Add-ITSourceWarning -Source $source -Text "$($read.Path): $($parsed.Other) line(s) are not in a form this module reads, and were left out." }
            if (-not $extract) { Add-ITSourceWarning -Source $source -Text "This package has no extract of the update lines, so they are read from $($read.Path), the last 5 MB of the log. It reaches less far back." }
            $records = $parsed.Events
            $source.Malformed = $parsed.Malformed
        }
        $source.Records = @($records).Count
        Set-ITSourcePeriod -Source $source -Events ([object[]]@($records))
    }
    $Session.Cache[$source.Key] = [object[]]@($records)

    # ---- the lists ----
    $source = Add-ITSessionSource -Session $Session -Record (New-ITSourceRecord -Name $names[1] -Kind 'Log' -Parser 'MacUpdateHistory' -Category 'Update')
    $all = New-Object 'System.Collections.Generic.List[object]'
    $history = Get-ITMacUpdateHistory -Session $Session
    foreach ($text in $history.Problems) { Add-ITSourceWarning -Source $source -Text $text }
    if ($history.Read) {
        $source.Files.Add([string]$history.Source)
        foreach ($entry in $history.Entries) {
            if (-not $entry.MacOS) { continue }
            $all.Add((New-ITMacUpdateEvent -Source $names[1] -EventId "$($names[1])|list#$($entry.Record)" -Utc $entry.Utc -Original $entry.Written -TimeBasis $entry.TimeBasis -SourceFile $entry.SourceFile -Record $entry.Record -Message "macOS lists it as installed: $($entry.Name), version $($entry.Version)$(if ($entry.Build) { ", build $($entry.Build)" })"))
        }
    }
    elseif ($history.Reason) { Add-ITSourceWarning -Source $source -Text $history.Reason }
    $installs = Read-ITMacJson -Session $Session -Path 'commands/install-history.json' -Request '/Library/Receipts/InstallHistory.plist'
    if ($installs.Error) { Add-ITSourceWarning -Source $source -Text "$($installs.Path) could not be read: $($installs.Error)" }
    elseif ($null -ne $installs.Data) {
        $source.Files.Add($installs.Path)
        $list = Get-ITPropertyValue $installs.Data 'entries'
        if ($list -isnot [System.Collections.IList]) { Add-ITSourceWarning -Source $source -Text "$($installs.Path) has no list of what was installed in the form this module reads." }
        $number = 0
        $oddVersion = 0
        foreach ($item in $list) {
            $number++
            $name = [string](Get-ITPropertyValue $item 'name')
            if ([string](Get-ITPropertyValue $item 'by') -cne 'softwareupdated' -or $name -cnotmatch '^macOS\b') { continue }
            if (-not (ConvertTo-ITMacVersion ([string](Get-ITPropertyValue $item 'version')))) { $oddVersion++ }
            $written = [string](Get-ITPropertyValue $item 'date')
            $utc = ConvertTo-ITUtcValue $written
            $all.Add((New-ITMacUpdateEvent -Source $names[1] -EventId "$($names[1])|install#$number" -Utc $utc -Original $written -TimeBasis $(if ($null -ne $utc) { 'Utc' } else { 'Unknown' }) -SourceFile $installs.Path -Record $number -Message "InstallHistory.plist, written by softwareupdated: $name, version $([string](Get-ITPropertyValue $item 'version'))"))
        }
        if ($oddVersion) { Add-ITSourceWarning -Source $source -Text "$($installs.Path): $oddVersion update(s) of macOS have a version this module does not read, so they are not followed." }
    }
    $settings = Read-ITMacJson -Session $Session -Path 'commands/software-update.json' -Request '/Library/Preferences/com.apple.SoftwareUpdate.plist'
    if ($settings.Error) { Add-ITSourceWarning -Source $source -Text "$($settings.Path) could not be read: $($settings.Error)" }
    elseif ($null -ne $settings.Data) {
        $source.Files.Add($settings.Path)
        $list = Get-ITPropertyValue $settings.Data 'firstOffered'
        $number = 0
        foreach ($item in $list) {
            $number++
            $written = [string](Get-ITPropertyValue $item 'date')
            $utc = ConvertTo-ITUtcValue $written
            $all.Add((New-ITMacUpdateEvent -Source $names[1] -EventId "$($names[1])|offer#$number" -Utc $utc -Original $written -TimeBasis $(if ($null -ne $utc) { 'Utc' } else { 'Unknown' }) -SourceFile $settings.Path -Record $number -Message "macOS noted a first offer: $([string](Get-ITPropertyValue $item 'product'))"))
        }
    }
    $running = Get-ITMacRunningVersion -Session $Session
    if ($running.Version) {
        $source.Files.Add($running.Path)
        $all.Add((New-ITMacUpdateEvent -Source $names[1] -EventId "$($names[1])|now" -TimeBasis 'Snapshot' -SourceFile $running.Path -Message "The Mac runs macOS $($running.Version)$(if ($running.Build) { " ($($running.Build))" }) at collection"))
    }
    $position = 0
    # In the order of their times, because the engine takes a source's records in the order written. A record without a
    # time comes first, except the version that runs, which is always the last.
    $sorted = [object[]]@($all | ForEach-Object { $position++; [pscustomobject]@{ Event = $_; Position = $position; Rank = $(if ($_.EventId -ceq "$($names[1])|now") { [datetime]::MaxValue } elseif ($null -ne $_.TimestampUtc) { $_.TimestampUtc } else { [datetime]::MinValue }) } } | Sort-Object Rank, Position | ForEach-Object { $_.Event })
    # Present when one of the lists was there: the version alone is not a list of updates.
    if ($history.Read -or $null -ne $installs.Data -or $null -ne $settings.Data) {
        $source.Present = $true
        $source.Parsed = $true
        $source.Records = $sorted.Count
        Set-ITSourcePeriod -Source $source -Events $sorted
    }
    $Session.Cache[$source.Key] = $sorted
    $Session.Cache['MacUpdateSources'] = $true
    $names
}
