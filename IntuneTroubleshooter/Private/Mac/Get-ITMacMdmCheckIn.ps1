function Resolve-ITMacLogTime {
    <#
    .SYNOPSIS
        The times of a macOS log whose lines carry local time without a year ('Oct  7 09:04:18'), in the order written.
    .DESCRIPTION
        The year is counted back from the time the file was last changed: a time that would be later than the one after it is
        of the year before. Lines can be up to two hours out of order (the clock goes back an hour in autumn).

        UTC comes from the Mac's time zone. When this computer does not know the zone (Windows PowerShell 5.1 does not know
        'Europe/Dublin'), the offset is measured: the last record is from the moment the file was changed, so the difference between
        the two, to the quarter hour, is the offset at the end of the log. Times from before the clock changed are then an
        hour out, so their basis is Ambiguous and Warning says why. Without either, UTC stays empty.
    .OUTPUTS
        An object with Utc, Local and Basis (arrays, one entry for each stamp) and Warning.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyCollection()][AllowEmptyString()][string[]] $Stamp, [AllowNull()] $ChangedUtc, [AllowNull()][AllowEmptyString()][string] $LastStamp, [System.TimeZoneInfo] $TimeZone)
    $count = $Stamp.Count
    $result = [pscustomobject]@{ Utc = [object[]]::new($count); Local = [object[]]::new($count); Basis = [string[]]::new($count); Warning = $null }
    for ($i = 0; $i -lt $count; $i++) { $result.Basis[$i] = 'Unknown' }
    if ($ChangedUtc -isnot [datetime]) { $result.Warning = "The log's times are the Mac's local time without a year, and when the log was last changed is not in the package, so they are not converted to UTC."; return $result }
    $month = @{ Jan = 1; Feb = 2; Mar = 3; Apr = 4; May = 5; Jun = 6; Jul = 7; Aug = 8; Sep = 9; Oct = 10; Nov = 11; Dec = 12 }
    $read = {
        param([string] $Text, [datetime] $NotAfter)
        if ($Text -notmatch '^(?<m>[A-Z][a-z]{2}) (?<d>[ 0-9][0-9]) (?<h>[0-9]{2}):(?<n>[0-9]{2}):(?<s>[0-9]{2})$') { return }
        $m = $month[$Matches['m']]; $d = [int]$Matches['d']; $h = [int]$Matches['h']; $n = [int]$Matches['n']; $s = [int]$Matches['s']
        if ($null -eq $m -or $d -lt 1 -or $h -gt 23 -or $n -gt 59 -or $s -gt 59) { return }
        # A 29 February exists in some years only, so the years before are tried too.
        for ($year = $NotAfter.Year; $year -ge [Math]::Max(1, $NotAfter.Year - 4); $year--) {
            if ($d -gt [datetime]::DaysInMonth($year, $m)) { continue }
            $made = [datetime]::new($year, $m, $d, $h, $n, $s)
            if ($made -le $NotAfter) { return $made }
        }
    }
    $offset = $null
    if ($null -ne $TimeZone) { $after = [datetime]::SpecifyKind([System.TimeZoneInfo]::ConvertTimeFromUtc($ChangedUtc, $TimeZone), [System.DateTimeKind]::Unspecified) }
    else {
        # No place on Earth is more than 14 hours ahead of UTC.
        $last = & $read ([string]$LastStamp) (Add-ITTimeSpan -Time ([datetime]::SpecifyKind($ChangedUtc, [System.DateTimeKind]::Unspecified)) -Minutes 846)
        $minutes = $(if ($null -ne $last) { ($last - [datetime]::SpecifyKind($ChangedUtc, [System.DateTimeKind]::Unspecified)).TotalMinutes })
        $rounded = $(if ($null -ne $minutes) { [Math]::Round($minutes / 15) * 15 })
        if ($null -eq $minutes -or $rounded -lt -720 -or [Math]::Abs($minutes - $rounded) -gt 2) { $result.Warning = "The log's times are the Mac's local time without a year, and the Mac's time zone is not known on this computer, so they are not converted to UTC."; return $result }
        $offset = [timespan]::FromMinutes($rounded)
        $after = $last
        $result.Warning = "The Mac's time zone is not known on this computer. The log's times were converted with the offset from UTC of its last record ($rounded minutes), so times from before a change of the clock may be an hour out."
    }
    $converted = @{}
    $previous = $null
    for ($i = $count - 1; $i -ge 0; $i--) {
        if ($null -ne $previous -and $Stamp[$i] -ceq $Stamp[$previous]) { $result.Utc[$i] = $result.Utc[$previous]; $result.Local[$i] = $result.Local[$previous]; $result.Basis[$i] = $result.Basis[$previous]; continue }
        $local = & $read $Stamp[$i] (Add-ITTimeSpan -Time $after -Minutes 120)
        if ($null -eq $local) { continue }
        $after = $local
        # An offset holds for at least half an hour, so it is worked out once for each.
        $key = [long][Math]::Floor($local.Ticks / 18000000000)
        $known = $converted[$key]
        if ($null -eq $known) {
            if ($null -ne $TimeZone) { $made = ConvertTo-ITUtcTime -LocalTime $local -TimeZone $TimeZone; $known = [pscustomobject]@{ Offset = $local.Ticks - $made.Utc.Ticks; Basis = $made.TimeBasis } }
            else { $known = [pscustomobject]@{ Offset = $offset.Ticks; Basis = 'Ambiguous' } }
            $converted[$key] = $known
        }
        $result.Local[$i] = $local
        # In year 1 or 9999 the offset can take the time out of the calendar: the stamp then has no UTC time.
        $ticks = $local.Ticks - $known.Offset
        if ($ticks -lt 0 -or $ticks -gt [datetime]::MaxValue.Ticks) { continue }
        $result.Utc[$i] = [datetime]::new($ticks, [System.DateTimeKind]::Utc)
        $result.Basis[$i] = $known.Basis
        $previous = $i
    }
    $result
}

function Read-ITMacMdmCheckIn {
    <#
    .SYNOPSIS
        Reads the check-ins with the MDM server from the collector's copy of macOS's log of MDM commands
        (logs/mdm-commands.log, from MCXTools.log).
    .DESCRIPTION
        The lines read, each after its head ('Oct  7 09:04:18 mdmclient[8044] [*] [0:MDMDaemon:HTTPUtil:<0xe9c1>] '):
            >>>>> Sending HTTP request (PUT) [Idle] >>>>>                         the Mac asks whether there is anything to do
            <<<<< Received HTTP response (200) [Acknowledged(DeviceInformation)] <<<<<  the server took the answer to a command
            <<<<< Received response '(null)' [Idle] <<<<<                         no answer came
            [CE] Sending 'Idle' request to server ==> Error Domain=NSURLErrorDomain Code=-1001 "..."   why
            APS: Received push message                                            Apple's push service asked the Mac to check in
        The other lines of the file are about profiles and apps (Read-ITMacMdmLog) and are left alone.

        User ID 0 with MDMDaemon is the channel of the Mac, another user ID with MDMAgent that of a signed-in user. A check-in is one
        activity (the <0x...> of a line) of one process in one channel. It starts with an Idle request, or with its first line
        when the log has no Idle for it, and lasts until its last reply. Ended says how the last request went:
        Answered, HttpError (a status other than 2xx), NoAnswer, or Open (no reply in the log). So a check-in that lost the
        connection half way is NoAnswer, though the server answered its first request. A push message belongs to the
        next check-in of its channel that starts within -PushSeconds.
    .OUTPUTS
        An object with Events (records for the flow engine, with the check-in's number in Data.Session), Sessions, FirstUtc, LastUtc,
        Unread and Warnings.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseLiteralInitializerForHashtable', '', Justification = 'Threads are compared as written; a literal is case-insensitive.')]
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyString()][string] $Text, [System.TimeZoneInfo] $TimeZone, [Parameter(Mandatory)][string] $Source, [Parameter(Mandatory)][string] $SourceFile, [double] $PushSeconds = 60)
    $culture = [System.Globalization.CultureInfo]::InvariantCulture
    $toUtc = [System.Globalization.DateTimeStyles]::AssumeUniversal -bor [System.Globalization.DateTimeStyles]::AdjustToUniversal
    $warnings = [System.Collections.Generic.List[string]]::new()
    $changed = $null
    $edge = @{ first = ''; last = '' }
    $unread = 0
    $kept = [System.Collections.Generic.List[object]]::new()
    $head = '(?-i)^(?<at>[A-Z][a-z]{2} [ \d]\d \d{2}:\d{2}:\d{2}) [^\[]+\[(?<pid>\d+)\] \[[^\]]*\] \[(?<uid>\d+):(?<part>MDMDaemon|MDMAgent)(?::[^\]<]*)?(?::?<(?<activity>0x[0-9a-f]+)>)?\] (?<message>(?:<<<<< Received |>>>>> Sending HTTP request |\[CE\] Sending |APS: Received push message).*)$'
    $number = 0
    foreach ($line in ($Text -split "`r?`n")) {
        $number++
        if ($number -le 5) {
            if ($line -match '^file changed \(utc\): (.+?)\s*$') {
                $parsed = [datetime]::MinValue
                if ([datetime]::TryParseExact($Matches[1], 'yyyy-MM-dd HH:mm:ss', $culture, $toUtc, [ref] $parsed)) { $changed = $parsed }
                else { $warnings.Add("When the log was last changed is not a time this module reads: '$(Format-ITFoundValue $Matches[1] 60)'.") }
                continue
            }
            if ($line -match '^(first|last) record: (.{0,15})') { $edge[$Matches[1]] = [string]$Matches[2]; continue }
        }
        if ($line -notmatch $head) {
            # A reply or a push whose head has another form is one this module should have read.
            if ($line -match '(?-i)\] (?:<<<<< Received |APS: Received push message)') { $unread++ }
            continue
        }
        $found = $Matches
        $message = [string]$found['message']
        $kind = $null; $what = $null; $ended = $null; $code = $null; $why = $null
        if ($message -match '(?-i)^<<<<< Received (?:HTTP response \((?<http>\d+)\)|response ''(?<none>[^'']*)'') \[(?<what>[A-Za-z]+(?:\((?<command>[A-Za-z]+)\))?)') {
            $kind = 'reply'; $what = $Matches['what']
            if ($Matches['http']) { $code = [string]$Matches['http']; $ended = $(if ($code -match '^2\d\d$') { 'Answered' } else { 'HttpError' }) }
            else { $ended = 'NoAnswer'; if ($Matches['none'] -cne '(null)') { $why = "The log holds '$(Format-ITFoundValue ([string]$Matches['none']) 100)' in place of a reply." } }
        }
        elseif ($message -match '(?-i)^>>>>> Sending HTTP request \([A-Z]+\) \[(?<what>[A-Za-z]+)(?::[0-9A-Fa-f-]{36})?\]') { $kind = 'start'; $what = $Matches['what'] }
        elseif ($message -match '(?-i)^\[CE\] Sending ''(?<what>[^'']+)'' request to server ==> Error Domain=\S+ Code=(?<code>-?\d+)(?: "(?<why>[^"]*)")?') { $kind = 'error'; $what = $Matches['what']; $code = [string]$Matches['code']; $why = [string]$Matches['why'] }
        elseif ($message -clike 'APS: *') { $kind = 'push' }
        # Any other request is the answer to a command about a profile or an app, which Read-ITMacMdmLog reads.
        elseif ($message -clike '>>>>> *') { continue }
        else { $unread++; continue }
        $uid = [string]$found['uid']
        $kept.Add([pscustomobject]@{
                Line = $number; At = [string]$found['at']; Kind = $kind; What = [string]$what; Ended = $ended; Code = $code; Why = $why; Message = $message
                Channel = $(if ($uid -eq '0' -and $found['part'] -ceq 'MDMDaemon') { 'device' } else { "user:$uid" }); Thread = "$uid|$($found['pid'])|$($found['activity'])"
            })
    }

    # The times of the kept lines, with those of the header around them.
    $rows = $kept.ToArray()
    $stamps = [string[]]@($edge['first']) + [string[]]@(foreach ($row in $rows) { $row.At }) + [string[]]@($edge['last'])
    $times = Resolve-ITMacLogTime -Stamp $stamps -ChangedUtc $changed -LastStamp $edge['last'] -TimeZone $TimeZone
    if ($times.Warning) { $warnings.Add($times.Warning) }

    $sessions = [System.Collections.Generic.List[object]]::new()
    $open = New-Object System.Collections.Hashtable ([System.StringComparer]::Ordinal)
    $pushes = @{}
    $template = [pscustomobject]@{
        PSTypeName = 'IntuneTroubleshooter.Event'; EventId = $null; TimestampUtc = $null; LocalTimestamp = $null; OriginalTimestamp = $null; TimeBasis = 'Unknown'
        Source = $Source; Category = 'Management'; Operation = $null; CorrelationId = $null; ApplicationId = $null; ScriptId = $null; UserContext = $null; Severity = 'Information'
        Message = $null; SourceFile = $SourceFile; Record = 0; Data = $null
    }
    $events = @(for ($i = 0; $i -lt $rows.Count; $i++) {
            $row = $rows[$i]
            $utc = $times.Utc[$i + 1]
            $record = $template.PSObject.Copy()
            $record.EventId = "$Source#$($row.Line)"
            $record.TimestampUtc = $utc
            $record.LocalTimestamp = $times.Local[$i + 1]
            $record.OriginalTimestamp = $row.At
            $record.TimeBasis = $times.Basis[$i + 1]
            $record.Message = $row.Message
            $record.Record = $row.Line
            $record.Data = @{ Session = 0; Channel = $row.Channel }
            if ($row.Kind -eq 'error' -or $row.Ended -in 'NoAnswer', 'HttpError') { $record.Severity = 'Error' }
            $record
            if ($row.Kind -eq 'push') {
                if ($null -eq $pushes[$row.Channel]) { $pushes[$row.Channel] = [System.Collections.Generic.List[object]]::new() }
                $pushes[$row.Channel].Add($record)
                continue
            }
            $session = $open[$row.Thread]
            if ($null -eq $session -or ($row.What -ceq 'Idle' -and $row.Kind -eq 'start')) {
                # The error of a request is written after its reply: on its own it says nothing about a check-in.
                if ($row.Kind -eq 'error') { continue }
                $session = [pscustomobject]@{
                    Index = $sessions.Count + 1; Channel = $row.Channel; StartUtc = $utc; EndUtc = $utc; Ended = 'Open'; Code = $null; Why = $null
                    Replies = 0; Commands = 0; Pushed = $false; Standing = $false
                }
                $sessions.Add($session)
                $open[$row.Thread] = $session
                if ($null -ne $pushes[$row.Channel]) {
                    foreach ($push in $pushes[$row.Channel]) {
                        if ($utc -is [datetime] -and $push.TimestampUtc -is [datetime] -and [Math]::Abs(($utc - $push.TimestampUtc).TotalSeconds) -le $PushSeconds) { $push.Data['Session'] = $session.Index; $session.Pushed = $true }
                    }
                    $pushes.Remove($row.Channel)
                }
            }
            $record.Data['Session'] = $session.Index
            if ($utc -is [datetime]) { $session.EndUtc = $utc }
            if ($row.Kind -eq 'reply') {
                $session.Ended = $row.Ended
                $session.Code = $(if ($row.Ended -eq 'HttpError') { $row.Code })
                $session.Why = $row.Why
                if ($row.Ended -eq 'Answered') { $session.Replies++; if ($row.What -cne 'Idle') { $session.Commands++ } }
            }
            elseif ($row.Kind -eq 'error' -and $session.Ended -eq 'NoAnswer') { $session.Code = $row.Code; $session.Why = $row.Why }
        })
    # The lines of a file cut at the collector's limit begin after the first record of the log.
    $first = $times.Utc[0]
    if ($Text.Length -ge 5200000 -and $rows.Count) { $first = $times.Utc[1] }
    [pscustomobject]@{ Events = [object[]]$events; Sessions = $sessions.ToArray(); FirstUtc = $first; LastUtc = $times.Utc[$stamps.Count - 1]; Unread = $unread; Warnings = $warnings.ToArray() }
}

function Get-ITMacCheckInRun {
    <#
    .SYNOPSIS
        The check-ins of one channel that failed at the end of the log, one after the other, and whether they are more than a
        sleeping Mac explains (AnalysisRulesMac.json timeRules.checkInRun).
    .DESCRIPTION
        A Mac tries to check in while it sleeps (Power Nap) and as it goes to sleep, and many of those tries get no answer. On the Mac
        this was made on, one check-in in five did, never more than four in a row for the Mac and six for the user, and
        each time a later one succeeded. So a run counts (Standing) only from minimumCount failures in a row over at least
        minimumHours, with no answer since. An HTTP status other than 2xx is an answer of the server, which sleep does not
        explain: it counts when it is the end of the latest check-in.
    .OUTPUTS
        An object with Count, FirstUtc, LastUtc, Hours, Standing, Kind (NoAnswer or HttpError), Code, Why, Codes (each with its
        count) and Sessions; nothing when the latest check-in that ended was answered.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyCollection()][object[]] $Sessions, [AllowNull()] $Rule, [Parameter(Mandatory)][string] $Channel)
    $failed = [System.Collections.Generic.List[object]]::new()
    for ($i = $Sessions.Count - 1; $i -ge 0; $i--) {
        if ($Sessions[$i].Ended -eq 'Open') { continue }
        if ($Sessions[$i].Ended -eq 'Answered') { break }
        $failed.Insert(0, $Sessions[$i])
    }
    if ($failed.Count -eq 0) { return }
    $minimum = Get-ITMacRuleNumber -Rule $Rule -Name 'minimumCount' -Default 6 -Minimum 1
    $hoursNeeded = Get-ITMacRuleNumber -Rule $Rule -Name $(if ($Channel -eq 'device') { 'minimumHours' } else { 'userMinimumHours' }) -Default $(if ($Channel -eq 'device') { 24 } else { 48 })
    $latest = $failed[$failed.Count - 1]
    $hours = $(if ($latest.EndUtc -is [datetime] -and $failed[0].StartUtc -is [datetime]) { ($latest.EndUtc - $failed[0].StartUtc).TotalHours })
    $codes = @($failed | Group-Object -Property { "$($_.Code)|$($_.Why)" } | Sort-Object -Property @{ Expression = 'Count'; Descending = $true }, Name | ForEach-Object { [pscustomobject]@{ Code = $_.Group[0].Code; Why = $_.Group[0].Why; Count = $_.Count } })
    [pscustomobject]@{
        Count = $failed.Count; FirstUtc = $failed[0].StartUtc; LastUtc = $latest.EndUtc; Hours = $hours; Kind = $latest.Ended; Code = $latest.Code; Why = $latest.Why; Codes = $codes
        Standing = ($latest.Ended -eq 'HttpError' -or ($failed.Count -ge $minimum -and $null -ne $hours -and $hours -ge $hoursNeeded)); Sessions = $failed.ToArray()
    }
}

function Register-ITMacMdmCheckInSource {
    <#
    .SYNOPSIS
        Puts the check-ins with the MDM server into the session as the source 'Mdm:MCXTools', so the flow engine reads them as it
        reads the agent log.
    .DESCRIPTION
        Every record is a line of the log as written, but one: when the last check-ins of a channel failed and that counts
        (Get-ITMacCheckInRun), a sentence that says so is added after the last of them, in the form the pattern mchk.run reads. A
        collector before 0.1.3 did not copy the log, and 0.1.3 copied only the lines about profiles and
        apps: the source is then absent, with the reason. Done once for a session.
    .OUTPUTS
        An object with Sessions, Runs (by channel), FirstUtc and LastUtc of the log, and Reason when nothing was read.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Changes the in-memory session only.')]
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Session, [Parameter(Mandatory)] $Knowledge)
    $done = $null
    if ($Session.Cache.TryGetValue('MacMdmCheckIns', [ref] $done)) { return $done }
    $name = 'Mdm:MCXTools'
    $done = [pscustomobject]@{ Sessions = [object[]]@(); Runs = @{}; FirstUtc = $null; LastUtc = $null; Reason = $null }
    $source = Add-ITSessionSource -Session $Session -Record (New-ITSourceRecord -Name $name -Kind 'Log' -Parser 'MacMdmCheckIn' -Category 'Management')
    $Session.Cache[$source.Key] = [object[]]@()
    $read = Read-ITMacText -Session $Session -Path 'logs/mdm-commands.log' -Request '/Library/Logs/MCXTools.log, the lines about profiles and apps'
    if ($read.Error) { $done.Reason = "$($read.Path) could not be read: $($read.Error)"; $source.Files.Add($read.Path); $source.Errors.Add($done.Reason) }
    elseif (-not $read.Found) { $done.Reason = [string]$read.Reason; Add-ITSourceWarning -Source $source -Text $done.Reason }
    else {
        $source.Files.Add($read.Path)
        $rules = $Knowledge.TimeRules
        $parsed = Read-ITMacMdmCheckIn -Text ([string]$read.Text) -TimeZone $(if ($null -ne $Session.TimeZone) { $Session.TimeZone.Info }) -Source $name -SourceFile $read.Path -PushSeconds (Get-ITMacRuleNumber -Rule (Get-ITPropertyValue $rules 'checkInPush') -Name 'windowSeconds' -Default 60)
        foreach ($text in $parsed.Warnings) { Add-ITSourceWarning -Source $source -Text $text }
        if ($parsed.Unread) { $source.Malformed = $parsed.Unread; Add-ITSourceWarning -Source $source -Text "$($parsed.Unread) line(s) about check-ins are not in a form this module knows; they were left out." }
        if ($parsed.Events.Count -eq 0) {
            $done.Reason = "$($read.Path) has no line about a check-in with the MDM server. A collector from before these lines were added leaves them out, so this is not proof that the Mac did not check in."
            Add-ITSourceWarning -Source $source -Text $done.Reason
        }
        else {
            $records = [System.Collections.Generic.List[object]]::new()
            $records.AddRange([object[]]$parsed.Events)
            $lastOf = @{}
            foreach ($record in $parsed.Events) { if ($record.Data['Session']) { $lastOf[$record.Data['Session']] = $record } }
            foreach ($channel in [string[]]@($parsed.Sessions | ForEach-Object { $_.Channel } | Select-Object -Unique)) {
                $run = Get-ITMacCheckInRun -Sessions ([object[]]@($parsed.Sessions | Where-Object { $_.Channel -ceq $channel })) -Rule (Get-ITPropertyValue $rules 'checkInRun') -Channel $channel
                if ($null -eq $run) { continue }
                $done.Runs[$channel] = $run
                if (-not $run.Standing) { continue }
                $run.Sessions[$run.Count - 1].Standing = $true
                # A status of the server is in the last line itself, so there is nothing to add.
                if ($run.Kind -eq 'HttpError') { continue }
                $last = $lastOf[$run.Sessions[$run.Count - 1].Index]
                $said = $last.PSObject.Copy()
                $said.EventId = "$($last.EventId)+"
                $said.Data = @{ Session = $last.Data['Session']; Channel = $channel }
                $said.Message = "The last $($run.Count) check-ins got no answer, counted by this module. The last line: $($last.Message)"
                $records.Add($said)
            }
            $source.Present = $true
            $source.Parsed = $true
            $source.Records = $parsed.Events.Count
            Set-ITSourcePeriod -Source $source -Events $records.ToArray()
            # The log covers the time from its own first to its last record, not that of the lines taken from it.
            if ($null -ne $parsed.FirstUtc) { $source.FirstUtc = $parsed.FirstUtc }
            if ($null -ne $parsed.LastUtc) { $source.LastUtc = $parsed.LastUtc }
            $done.Sessions = $parsed.Sessions
            $done.FirstUtc = $source.FirstUtc
            $done.LastUtc = $source.LastUtc
            $Session.Cache[$source.Key] = $records.ToArray()
        }
    }
    $Session.Cache['MacMdmCheckIns'] = $done
    $done
}

function Get-ITMacMdmCheckInInstance {
    <#
    .SYNOPSIS
        The check-ins with the MDM server: one instance for the Mac's channel and one for each user's, one attempt for each check-in.
    .DESCRIPTION
        Each attempt has Session (Read-ITMacMdmCheckIn). Extra holds LastAnswered (the latest check-in that ended with an answer), Run
        (Get-ITMacCheckInRun) and Seen (Register-ITMacMdmCheckInSource).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Context, [Parameter(Mandatory)] $Session)
    $flow = $Context.Knowledge.FlowById['macMdmCheckIn']
    if ($null -eq $flow) { return , @() }
    $seen = Register-ITMacMdmCheckInSource -Session $Session -Knowledge $Context.Knowledge
    $itemsOf = @{}
    foreach ($match in (Get-ITFlowItem -Context $Context -PatternId (Get-ITMacPatternId -Context $Context -Prefix 'mchk.'))) {
        $number = $match.Record.Data['Session']
        if (-not $number) { continue }
        if ($null -eq $itemsOf[$number]) { $itemsOf[$number] = [System.Collections.Generic.List[object]]::new() }
        $itemsOf[$number].Add([pscustomobject]@{ M = $match; Link = $(if ($match.PatternId -eq 'mchk.push') { 'timeOnly' } else { 'sharedId' }) })
    }
    $instances = [ordered]@{}
    foreach ($entry in $seen.Sessions) {
        $items = $itemsOf[$entry.Index]
        if ($null -eq $items) { continue }
        $instance = $instances[$entry.Channel]
        if ($null -eq $instance) {
            $label = $(if ($entry.Channel -eq 'device') { 'This Mac' } else { "User ID $($entry.Channel.Substring(5))" })
            $instance = New-ITFlowInstance -Flow $flow -Key $entry.Channel -KeyParts @{ channel = $entry.Channel } -Label $label
            $instance.Extra['Seen'] = $seen
            $instance.Extra['LastAnswered'] = $null
            $instance.Extra['Run'] = $seen.Runs[$entry.Channel]
            $instances[$entry.Channel] = $instance
        }
        $attempt = New-ITFlowAttempt -Instance $instance -OpenedBy $items[0].M
        $attempt.Items.AddRange($items)
        $attempt | Add-Member -NotePropertyName Session -NotePropertyValue $entry
        if ($entry.Ended -eq 'Answered') { $instance.Extra['LastAnswered'] = $entry }
    }
    $instances.Values
}

function Get-ITMacMdmDecidingAttempt {
    <#
    .SYNOPSIS
        The check-in that decides how a channel stands: the latest one when the failures at the end of the log count, else the
        latest that ended with an answer; nothing when there is neither (Get-ITDecidingAttempt then takes the latest).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyCollection()][object[]] $Attempts)
    $answered = $null
    foreach ($attempt in $Attempts) {
        if ($null -eq $attempt.PSObject.Properties['Session']) { continue }
        if ($attempt.Session.Ended -eq 'Answered') { $answered = $attempt }
        if ($attempt.Session.Standing) { return $attempt }
    }
    $answered
}

function Get-ITMacMdmTally {
    <#
    .SYNOPSIS
        How the check-ins of a channel ended (Get-ITSessionTally): Succeeded with an answer; Failed when the server turned the check-in down, or when it is
        one of the unanswered ones at the end of the log that count; NoEnd for the others without an answer, which are normal
        for a Mac that sleeps.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Instance)
    $counts = @{ Answered = 0; HttpError = 0; NoAnswer = 0; Open = 0 }
    foreach ($attempt in $Instance.Attempts) { $counts[$attempt.Session.Ended]++ }
    $run = $Instance.Extra['Run']
    $standing = $(if ($null -ne $run -and $run.Standing) { @($run.Sessions | Where-Object { $_.Ended -eq 'NoAnswer' }).Count } else { 0 })
    [pscustomobject]@{ Succeeded = $counts['Answered']; Failed = $counts['HttpError'] + $standing; NoEnd = $counts['NoAnswer'] - $standing + $counts['Open'] }
}

function Get-ITMacCheckInAge {
    <#
    .SYNOPSIS
        Whether the Mac went without a successful check-in for longer than it should (AnalysisRulesMac.json timeRules.checkInAge),
        and how sure that is; nothing when it did not.
    .DESCRIPTION
        A Mac that is switched off does not check in, so the age alone proves little. Used is true when the Intune agent's log shows its own
        check-ins on at least inUseMinimumDays different days after the last answer: the Mac was on and online then, and
        inUseDays without an answer is enough. Without that, only quietDays counts, and whether the Mac was in use cannot be told.
    .OUTPUTS
        An object with Days, Used, UsedDays, LastUsed (the match of the latest agent check-in) and Presence, or nothing.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $LastAnswered, [Parameter(Mandatory)] $Context)
    $end = $Context.EvidenceEndUtc
    if ($LastAnswered.EndUtc -isnot [datetime] -or $end -isnot [datetime]) { return }
    $rule = Get-ITPropertyValue $Context.Knowledge.TimeRules 'checkInAge'
    $days = ($end - $LastAnswered.EndUtc).TotalDays
    $lastUsed = $null
    $on = @{}
    foreach ($match in (Get-ITPatternMatchList -Index $Context.Index -PatternId 'magt.fetch.done')) {
        if ($match.TimeUtc -isnot [datetime] -or ($match.TimeUtc - $LastAnswered.EndUtc).TotalHours -le 1) { continue }
        $on[$match.TimeUtc.ToString('yyyyMMdd', [Globalization.CultureInfo]::InvariantCulture)] = $true
        if ($null -eq $lastUsed -or $match.TimeUtc -gt $lastUsed.TimeUtc) { $lastUsed = $match }
    }
    if ($days -ge (Get-ITMacRuleNumber -Rule $rule -Name 'inUseDays' -Default 3) -and $on.Count -ge (Get-ITMacRuleNumber -Rule $rule -Name 'inUseMinimumDays' -Default 2)) {
        return [pscustomobject]@{ Days = $days; Used = $true; UsedDays = $on.Count; LastUsed = $lastUsed; Presence = [pscustomobject]@{ State = 'stillPresent'; Why = "The Intune agent checked in on $($on.Count) days after the last answer of the MDM server, so the Mac was on and online, and no check-in with the MDM server succeeded up to the end of the evidence." } }
    }
    if ($days -ge (Get-ITMacRuleNumber -Rule $rule -Name 'quietDays' -Default 30)) {
        return [pscustomobject]@{ Days = $days; Used = $false; UsedDays = $on.Count; LastUsed = $lastUsed; Presence = [pscustomobject]@{ State = 'cannotTell'; Why = 'Nothing in the package shows that the Mac was in use since then, and a Mac that is switched off does not check in.' } }
    }
}

function Get-ITMacMdmPresence {
    <#
    .SYNOPSIS
        Whether the failure of a channel's check-ins is still present at collection.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Instance, [Parameter(Mandatory)] $Context)
    $run = $Instance.Extra['Run']
    if ($null -eq $run) { return [pscustomobject]@{ State = 'cannotTell'; Why = 'The log does not say how the latest check-in ended.' } }
    if (-not $run.Standing) { return [pscustomobject]@{ State = 'cannotTell'; Why = "The log holds no check-in that ended with an answer, and $(if ($run.Count -eq 1) { 'one' } else { [string]$run.Count }) without. That is too few to call it a failure: a Mac that sleeps misses answers." } }
    $days = Get-ITMacRuleNumber -Rule (Get-ITPropertyValue $Context.Knowledge.TimeRules 'checkInRun') -Name 'recentDays' -Default 2
    $end = $Context.EvidenceEndUtc
    if ($run.LastUtc -isnot [datetime] -or $end -isnot [datetime]) { return [pscustomobject]@{ State = 'cannotTell'; Why = 'The time of the last check-in or the end of the evidence is not known.' } }
    if (($end - $run.LastUtc).TotalDays -gt $days) { return [pscustomobject]@{ State = 'cannotTell'; Why = "The last failed check-in is more than $days days before the end of the evidence, and the log holds none after it." } }
    [pscustomobject]@{ State = 'stillPresent'; Why = "The latest check-in in the log failed, within $days days of the end of the evidence, and none succeeded after it." }
}

function Get-ITMacMdmFinding {
    <#
    .SYNOPSIS
        The findings of a channel's check-ins: MSYNC-001 (the Mac's check-ins fail), MSYNC-002 (none succeeded for a long time)
        and MSYNC-003 (a user's check-ins fail while the Mac's do not).
    .DESCRIPTION
        A few check-ins without an answer are no finding (Get-ITMacCheckInRun). A status of the server other than 2xx has not been seen
        in a log yet, so a finding made of one is Possible.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Instance, [Parameter(Mandatory)] $Context)
    $run = $Instance.Extra['Run']
    $lastAnswered = $Instance.Extra['LastAnswered']
    $isDevice = $Instance.Key -ceq 'device'
    $step = Find-ITItemById -List $Instance.Deciding.Steps -Value 'answer'
    $match = {
        param($Entry, [string] $Note)
        $all = @(foreach ($attempt in $Instance.Attempts) { if ($attempt.Session.Index -eq $Entry.Index) { foreach ($item in $attempt.Items) { if ($item.M.PatternId -in 'mchk.reply', 'mchk.httperror', 'mchk.noreply', 'mchk.neterror') { $item.M } } } })
        if ($all.Count) { New-ITAnalysisEvidence -Match $all[$all.Count - 1] -Link 'sharedId' -Note $Note }
    }
    if ($null -ne $lastAnswered -and $Instance.Presence -eq 'none') {
        $since = $(if ($null -ne $run) { [string]$run.Count } else { 'none' })
        $Instance.PresenceWhy = "A check-in ended with an answer at $(Format-ITMacFindingTime $lastAnswered.EndUtc). Check-ins without an answer since then: $since$(if ($null -ne $run) { ', too few to call it a failure, as a Mac that sleeps misses answers' })."
    }
    $lastText = $(if ($null -ne $lastAnswered) { "The last check-in that ended with an answer was at $(Format-ITMacFindingTime $lastAnswered.EndUtc)." } else { "The log, which begins at $(Format-ITMacFindingTime $Instance.Extra['Seen'].FirstUtc), holds none that ended with an answer." })
    if ($null -ne $run -and $run.Standing) {
        if (-not $isDevice) {
            # The Mac's own channel uses the same network and server: while it fails too, that finding says it all.
            $device = $Instance.Extra['Seen'].Runs['device']
            if ($null -ne $device -and $device.Standing) { return }
        }
        $reasons = @(foreach ($entry in @($run.Codes | Select-Object -First 3)) {
                if ($entry.Why -or $entry.Code) { "$(if ($entry.Why) { "'$(Format-ITFoundValue $entry.Why 200)'" } else { 'no reason' })$(if ($entry.Code) { " (code $(Format-ITFoundValue $entry.Code 40))" })$(if ($run.Count -gt 1) { ", $($entry.Count) of $($run.Count)" })" }
            })
        $causes = @()
        if ($run.Kind -eq 'NoAnswer' -and $run.Code -eq '-1009') { $causes = @(New-ITLikelyCause -Text 'The Mac had no network connection when it tried to check in.' -Confidence 'Possible' -Basis "macOS's own words for the latest failure: '$(Format-ITFoundValue ([string]$run.Why) 200)'" -Context $Context) }
        $values = @{
            what      = $(if ($run.Kind -eq 'HttpError') { "was turned down by the MDM server with the HTTP status $($run.Code)" } elseif ($run.Count -eq 1) { 'got no answer from the MDM server' } else { "got no answer from the MDM server, $($run.Count) times in a row" })
            who       = $Instance.Label
            count     = $run.Count
            firstText = (Format-ITMacFindingTime $run.FirstUtc)
            lastText  = (Format-ITMacFindingTime $run.LastUtc)
            answered  = $lastText
            reason    = $(if ($reasons.Count) { " What macOS wrote: $($reasons -join '; ')." })
        }
        $evidence = @(& $match $run.Sessions[$run.Count - 1] 'The latest check-in.'; if ($run.Count -gt 1) { & $match $run.Sessions[0] "The first of the $($run.Count) that failed." }; if ($null -ne $lastAnswered) { & $match $lastAnswered 'The last check-in that ended with an answer.' })
        $presence = Get-ITMacMdmPresence -Instance $Instance -Context $Context
        $Instance.Presence = $presence.State
        $Instance.PresenceWhy = $presence.Why
        $finding = New-ITFinding -RuleId $(if ($isDevice) { 'MSYNC-001' } else { 'MSYNC-003' }) -Context $Context -Values $values -Instance $Instance -Step $step -Confidence $(if ($run.Kind -eq 'HttpError') { 'Possible' } else { 'High confidence' }) -Presence $presence -Evidence $evidence -LikelyCauses $causes -Occurrences $run.Count -FirstSeenUtc $run.FirstUtc -LastSeenUtc $run.LastUtc -Code ([string]$run.Code)
        # The code is one of Apple's networking or an HTTP status, not a Windows code: a hexadecimal form of it means nothing.
        if ($null -ne $finding -and $null -ne $finding.ErrorCode) { $finding.ErrorCode.Hex = $null }
        return $finding
    }
    if (-not $isDevice -or $null -eq $lastAnswered) { return }
    $age = Get-ITMacCheckInAge -LastAnswered $lastAnswered -Context $Context
    if ($null -eq $age) { return }
    $evidence = @(& $match $lastAnswered 'The last check-in that ended with an answer.'; if ($null -ne $age.LastUsed) { New-ITAnalysisEvidence -Match $age.LastUsed -Link 'timeOnly' -Note 'The latest check-in of the Intune agent, which has its own connection to Intune.' })
    $values = @{
        days     = [int][Math]::Floor($age.Days)
        lastText = (Format-ITMacFindingTime $lastAnswered.EndUtc)
        endText  = (Format-ITMacFindingTime $Context.EvidenceEndUtc)
        used     = $(if ($age.Used) { " The Mac was on in that time: the Intune agent checked in on $($age.UsedDays) days." } else { ' The package does not show whether the Mac was in use in that time. A Mac that is switched off does not check in.' })
        failed   = $(if ($null -ne $run) { " $($run.Count) check-in(s) after it got no answer." })
    }
    $Instance.Presence = $age.Presence.State
    $Instance.PresenceWhy = $age.Presence.Why
    $finding = New-ITFinding -RuleId 'MSYNC-002' -Context $Context -Values $values -Instance $Instance -Step $step -Confidence $(if ($age.Used) { 'High confidence' } else { 'Possible' }) -Presence $age.Presence -Evidence $evidence -FirstSeenUtc $lastAnswered.EndUtc -LastSeenUtc $Context.EvidenceEndUtc -Code '' -Placed 'flow only'
    # Without a sign that the Mac was on, the same words weigh less.
    if ($null -ne $finding -and -not $age.Used) { $finding.Severity = 'Low' }
    $finding
}

function Get-ITMacMdmDetail {
    <#
    .SYNOPSIS
        What the report says about a channel's check-ins beyond the steps: the time the log covers, the latest that ended with an
        answer, those at the end of the log that did not, and why check-ins got none, in macOS's words.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Instance)
    $seen = $Instance.Extra['Seen']
    $run = $Instance.Extra['Run']
    $lastAnswered = $Instance.Extra['LastAnswered']
    $entries = @($Instance.Attempts | ForEach-Object { $_.Session })
    $failed = @($entries | Where-Object { $_.Ended -in 'NoAnswer', 'HttpError' })
    [pscustomobject]@{
        LogFirstUtc     = $seen.FirstUtc
        LogLastUtc      = $seen.LastUtc
        CheckIns        = $entries.Count
        Pushed          = @($entries | Where-Object { $_.Pushed }).Count
        LastAnsweredUtc = $(if ($null -ne $lastAnswered) { $lastAnswered.EndUtc })
        Unanswered      = $failed.Count
        SinceAnswered   = $(if ($null -ne $run) { $run.Count } else { 0 })
        Reasons         = @($failed | Group-Object -Property { "$($_.Code)|$($_.Why)" } | Sort-Object -Property @{ Expression = 'Count'; Descending = $true }, Name | Select-Object -First 5 | ForEach-Object { [pscustomobject]@{ Code = $_.Group[0].Code; Text = $_.Group[0].Why; Count = $_.Count } })
    }
}
