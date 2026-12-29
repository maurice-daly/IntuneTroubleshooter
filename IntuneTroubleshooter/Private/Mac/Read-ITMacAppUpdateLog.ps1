function Compare-ITMacAppVersion {
    <#
    .SYNOPSIS
        -1, 0 or 1 when the first version of an app is older than, the same as or newer than the second; nothing when
        they are not of one form, so that the caller never takes "not known" for "older".
    .DESCRIPTION
        An app has two versions, the one it shows (16.118.1) and its build (16.118.26121929), and the package of an update names one
        of them. Two versions are compared only when they have as many parts and their first parts are about as long:
        26.228.1122 and 26228.1122.0003 are the same OneDrive, and comparing them as numbers would be wrong.
    #>
    [CmdletBinding()]
    param([AllowNull()][AllowEmptyString()][string] $First, [AllowNull()][AllowEmptyString()][string] $Second)
    if (-not $First -or -not $Second) { return }
    if ($First -ceq $Second) { return 0 }
    # [0-9], not \d: \d also matches the digits of other scripts, which [long] below refuses with an error.
    $form = '^[0-9]{1,12}(\.[0-9]{1,12}){0,5}$'
    if ($First -notmatch $form -or $Second -notmatch $form) { return }
    $a = $First.Split('.')
    $b = $Second.Split('.')
    if ($a.Count -ne $b.Count -or [Math]::Abs($a[0].Length - $b[0].Length) -gt 1) { return }
    for ($i = 0; $i -lt $a.Count; $i++) {
        $left = [long]$a[$i]
        $right = [long]$b[$i]
        if ($left -ne $right) { return $(if ($left -lt $right) { -1 } else { 1 }) }
    }
    0
}

function Get-ITMacMicrosoftApp {
    <#
    .SYNOPSIS
        The Microsoft apps on a Mac that Microsoft AutoUpdate knows, from commands/apps.txt, with their versions.
    .DESCRIPTION
        An app is known by its bundle ID (Data/Facts/AppUpdatesMac.json). AppStore is empty when the package does not say
        where the app is from: a collector before 0.1.5 did not record it. ChangedUtc is the date of the app's folder,
        which an update changes, and so do other things. The collector writes a heading and one line for each app, with tabs
        between the values. A file without any such line is in another form: that is Error, never a Mac without apps. Odd
        counts single lines in another form.
    .OUTPUTS
        An object with Apps (AppId, Name, BundleId, Version, Build, AppStore, ChangedUtc, Record), Odd, Read, Path, Reason and Error.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Session)
    $done = $null
    if ($Session.Cache.TryGetValue('MacMicrosoftApps', [ref] $done)) { return $done }
    $read = Read-ITMacText -Session $Session -Path 'commands/apps.txt' -Request 'Apps in /Applications: identifier and version'
    $result = [pscustomobject]@{ Apps = @(); Odd = 0; Read = $false; Path = $read.Path; Reason = $read.Reason; Error = $read.Error }
    $lines = [string[]]@()
    if ($read.Found -and -not $read.Error) {
        $lines = [string[]]@([string]$read.Text -split "`r?`n")
        if (@($lines | Where-Object { ($_ -split "`t").Count -ge 4 }).Count -eq 0) { $result.Error = 'The list of apps is not in the form this module reads (app, identifier, version and build, with tabs between them), so which Microsoft apps are on the Mac is not known.' }
    }
    if ($read.Found -and -not $result.Error) {
        $result.Read = $true
        $known = Get-ITPropertyValue (Get-ITFactCatalog -Name AppUpdatesMac) 'apps'
        $number = 0
        $result.Apps = [object[]]@(foreach ($line in $lines) {
                $number++
                $cells = $line -split "`t"
                if ($cells.Count -lt 4) { if ($line.Trim()) { $result.Odd++ }; continue }
                foreach ($app in $known) {
                    $bundle = [string](Get-ITPropertyValue $app 'bundleId')
                    if (-not $bundle -or $bundle -cne $cells[1]) { continue }
                    $changed = [datetime]::MinValue
                    $dated = $cells.Count -gt 4 -and [datetime]::TryParseExact($cells[4], 'yyyy-MM-dd HH:mm:ss', [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]'AssumeUniversal, AdjustToUniversal', [ref] $changed)
                    $store = $(if ($cells.Count -gt 5) { if ($cells[5] -ceq 'yes') { $true } elseif ($cells[5] -ceq 'no') { $false } })
                    [pscustomobject]@{ AppId = [string](Get-ITPropertyValue $app 'id'); Name = [string](Get-ITPropertyValue $app 'name'); BundleId = $bundle; Version = $cells[2]; Build = $cells[3]; AppStore = $store; ChangedUtc = $(if ($dated) { $changed }); Record = $number }
                }
            })
    }
    $Session.Cache['MacMicrosoftApps'] = $result
    $result
}

function ConvertTo-ITMacAppUpdateUtc {
    <#
    .SYNOPSIS
        The UTC time of a line of Microsoft AutoUpdate's log, with how certain it is (TimeBasis).
    .DESCRIPTION
        The log is in the Mac's local time, without an offset. At each look for updates AutoUpdate also writes the time
        in UTC, so those lines prove the offset the Mac had then (-Anchor: objects with Local and Minutes, in order).

        - Within 15 minutes of such a line, or between two that agree: Utc.
        - Between two that differ (a change of the clock, or a journey): the nearer one, Ambiguous.
        - Before the first or after the last: Utc when the package's time zone gives the same offset, else the nearer
          one, Ambiguous.
        - Without any: the package's time zone (ConvertTo-ITUtcTime).
        - A time the offset takes out of the calendar (year 1 or 9999): no UTC time, Unknown.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][datetime] $Local, [AllowEmptyCollection()][object[]] $Anchor = @(), [System.TimeZoneInfo] $TimeZone)
    if ($Anchor.Count -eq 0) { return ConvertTo-ITUtcTime -LocalTime $Local -TimeZone $TimeZone }
    $before = $null
    $after = $null
    foreach ($entry in $Anchor) { if ($entry.Local -le $Local) { $before = $entry } elseif ($null -eq $after) { $after = $entry } }
    $near = $before
    if ($null -eq $near -or ($null -ne $after -and ($after.Local - $Local) -lt ($Local - $before.Local))) { $near = $after }
    $ticks = $Local.Ticks - [long]$near.Minutes * [timespan]::TicksPerMinute
    if ($ticks -lt 0 -or $ticks -gt [datetime]::MaxValue.Ticks) { return [pscustomobject]@{ Utc = $null; TimeBasis = 'Unknown' } }
    $utc = [datetime]::new($ticks, [System.DateTimeKind]::Utc)
    $certain = $false
    if ([Math]::Abs(($near.Local - $Local).TotalMinutes) -le 15) { $certain = $true }
    elseif ($null -ne $before -and $null -ne $after) { $certain = $before.Minutes -eq $after.Minutes }
    elseif ($null -ne $TimeZone) { $zoned = ConvertTo-ITUtcTime -LocalTime $Local -TimeZone $TimeZone; $certain = $zoned.TimeBasis -eq 'DeviceTimeZone' -and $zoned.Utc -eq $utc }
    [pscustomobject]@{ Utc = $utc; TimeBasis = $(if ($certain) { 'Utc' } else { 'Ambiguous' }) }
}

function Read-ITMacAppUpdateLog {
    <#
    .SYNOPSIS
        Reads the collector's extract of Microsoft AutoUpdate's log (logs/autoupdate.log) into normalised events.
    .DESCRIPTION
        The extract starts with how many lines the whole log had and the times of its first and last one. Then each line
        is a local time, the name of a record and its values:
            2026-12-02 18:54:51 DownloadFailed AppID=OPIM2019 UpdateID=... ErrorDomain=NSURLErrorDomain ErrorCode=-1001
        A name with a dot is the log's own; the others are names the collector gives (docs/MACOS-COLLECTOR.md). A value
        in a form the collector does not know is a question mark. Microsoft does not document the log; its form was seen
        with AutoUpdate 4.86 and 4.87.
    .OUTPUTS
        An object with Events, FirstUtc and LastUtc (of the whole log), Anchors, Other (lines in no known form), Unknown
        (lines with a question mark for a value) and Error.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyString()][string] $Text, [string] $Source = 'AppUpdate:AutoUpdate', [string] $SourceFile, [System.TimeZoneInfo] $TimeZone)
    $result = [pscustomobject]@{ Events = @(); FirstUtc = $null; LastUtc = $null; Anchors = @(); Other = 0; Unknown = 0; Error = $null }
    $culture = [System.Globalization.CultureInfo]::InvariantCulture
    $time = { param([string] $Written) $value = [datetime]::MinValue; if ([datetime]::TryParseExact($Written, 'yyyy-MM-dd HH:mm:ss', $culture, [System.Globalization.DateTimeStyles]::None, [ref] $value)) { $value } }
    try {
        $lines = New-Object 'System.Collections.Generic.List[object]'
        $anchors = New-Object 'System.Collections.Generic.List[object]'
        $edges = @{}
        $number = 0
        foreach ($line in ($Text -split "`r?`n")) {
            $number++
            if (-not $line.Trim() -or $line -match '^records: \d+$') { continue }
            if ($line -match '^(first|last) record: (.+)$') { $edges[$Matches[1]] = & $time $Matches[2]; continue }
            if ($line -notmatch '^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) ([A-Za-z.]+(?: .*)?)$') { $result.Other++; continue }
            $written = $Matches[1]
            $message = $Matches[2]
            $local = & $time $written
            if ($null -eq $local) { $result.Other++; continue }
            if ($message -match '=\?(?: |$)') { $result.Unknown++ }
            $lines.Add([pscustomobject]@{ Local = $local; Written = $written; Message = $message; Number = $number })
            if ($message -cmatch '^LastUpdate Utc=(\S+)$') {
                $stated = ConvertTo-ITUtcValue $Matches[1]
                if ($stated -isnot [datetime]) { continue }
                # An offset is a multiple of 15 minutes. A line whose two times do not give one proves nothing.
                $difference = ($local - [datetime]::SpecifyKind($stated, [System.DateTimeKind]::Unspecified)).TotalMinutes
                $minutes = 15 * [Math]::Round($difference / 15)
                if ([Math]::Abs($difference - $minutes) -le 2 -and [Math]::Abs($minutes) -le 840) { $anchors.Add([pscustomobject]@{ Local = $local; Minutes = [int]$minutes }) }
            }
        }
        $result.Anchors = $anchors.ToArray()
        $result.Events = [object[]]@(foreach ($line in $lines) {
                $converted = ConvertTo-ITMacAppUpdateUtc -Local $line.Local -Anchor $result.Anchors -TimeZone $TimeZone
                $record = New-ITMacUpdateEvent -Source $Source -EventId "$Source#$($line.Number)" -Utc $converted.Utc -Local $line.Local -Original $line.Written -TimeBasis $converted.TimeBasis -Message $line.Message -SourceFile $SourceFile -Record $line.Number -Process 'Microsoft AutoUpdate'
                $record.Category = 'AppUpdate'
                $record
            })
        foreach ($edge in 'first', 'last') {
            if ($edges[$edge] -isnot [datetime]) { continue }
            $converted = (ConvertTo-ITMacAppUpdateUtc -Local $edges[$edge] -Anchor $result.Anchors -TimeZone $TimeZone).Utc
            if ($edge -eq 'first') { $result.FirstUtc = $converted } else { $result.LastUtc = $converted }
        }
    }
    catch { $result.Error = "The lines about updates of Microsoft apps could not be read: $(Format-ITFoundValue $_.Exception.GetBaseException().Message 300)" }
    $result
}

function Register-ITMacAppUpdateSource {
    <#
    .SYNOPSIS
        Puts what a Mac package holds about updates of Microsoft apps into the session as two sources for the flow
        engine: 'AppUpdate:AutoUpdate' (Microsoft AutoUpdate's log) and 'AppUpdate:Installed' (the versions installed at
        collection).
    .DESCRIPTION
        AppUpdate:Installed has one record for each app, with a message this module writes from commands/apps.txt. It has
        no time: it says what was installed when the package was made, and not since when.

        A source without a file is registered as absent with the collector's reason in Warnings. A package of a
        collector before 0.1.5 has no log of AutoUpdate. Done once for a session.
    .OUTPUTS
        The names registered.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Changes the in-memory session only.')]
    [CmdletBinding()]
    [OutputType([string[]])]
    param([Parameter(Mandatory)] $Session)
    $names = [string[]]@('AppUpdate:AutoUpdate', 'AppUpdate:Installed')
    if ($Session.Cache.ContainsKey('MacAppUpdateSources')) { return $names }

    $source = Add-ITSessionSource -Session $Session -Record (New-ITSourceRecord -Name $names[0] -Kind 'Log' -Parser 'MacAppUpdateLog' -Category 'AppUpdate')
    $read = Read-ITMacText -Session $Session -Path 'logs/autoupdate.log' -Request '/Library/Logs/Microsoft/autoupdate.log, the records about updates' -MaxBytes 16MB
    $log = [pscustomobject]@{ Read = $false; Path = $read.Path; Reason = $read.Reason; FirstUtc = $null; LastUtc = $null }
    $records = @()
    if (-not $read.Found) { Add-ITSourceWarning -Source $source -Text ([string]$read.Reason) }
    else {
        $source.Files.Add($read.Path)
        $source.Present = $true
        $source.Parsed = $true
        $fault = $read.Error
        if (-not $fault) {
            $parsed = Read-ITMacAppUpdateLog -Text ([string]$read.Text) -Source $names[0] -SourceFile $read.Path -TimeZone $(if ($null -ne $Session.TimeZone) { $Session.TimeZone.Info })
            $fault = $parsed.Error
            if ($parsed.Other) { Add-ITSourceWarning -Source $source -Text "$($read.Path): $($parsed.Other) line(s) are not in a form this module reads, and were left out." }
            if ($parsed.Unknown) { Add-ITSourceWarning -Source $source -Text "$($read.Path): $($parsed.Unknown) line(s) had a value in a form the collector does not know, so it wrote a question mark for it." }
            $records = $parsed.Events
            $source.Malformed = $parsed.Other
            $log.FirstUtc = $parsed.FirstUtc
            $log.LastUtc = $parsed.LastUtc
        }
        if ($fault) { $source.Errors.Add("$($read.Path): $fault"); $log.Reason = $fault } else { $log.Read = $true }
        $source.Records = @($records).Count
        Set-ITSourcePeriod -Source $source -Events ([object[]]@($records))
    }
    $Session.Cache[$source.Key] = [object[]]@($records)
    $Session.Cache['MacAppUpdateLog'] = $log

    $source = Add-ITSessionSource -Session $Session -Record (New-ITSourceRecord -Name $names[1] -Kind 'Log' -Parser 'MacAppUpdateInstalled' -Category 'AppUpdate')
    $installed = Get-ITMacMicrosoftApp -Session $Session
    $events = @(foreach ($app in $installed.Apps) {
            if (-not $app.Build) { continue }
            $record = New-ITMacUpdateEvent -Source $names[1] -EventId "$($names[1])#$($app.Record)" -TimeBasis 'Snapshot' -SourceFile $installed.Path -Record $app.Record -Message "Installed at collection: $($app.AppId), version $($app.Build)$(if ($app.Version) { ", shown as $($app.Version)" })"
            $record.Category = 'AppUpdate'
            $record
        })
    if ($installed.Read) {
        $source.Files.Add($installed.Path)
        $source.Present = $true
        $source.Parsed = $true
        $source.Records = $events.Count
    }
    elseif ($installed.Error) { $source.Errors.Add("$($installed.Path): $($installed.Error)") }
    else { Add-ITSourceWarning -Source $source -Text ([string]$installed.Reason) }
    $Session.Cache[$source.Key] = [object[]]$events
    $Session.Cache['MacAppUpdateSources'] = $true
    $names
}

function Get-ITMacAppUpdateLook {
    <#
    .SYNOPSIS
        What Microsoft AutoUpdate's log says beside the updates themselves: its latest look for updates, the apps it
        found nothing for, the deadlines it holds, and how it checks.
    .DESCRIPTION
        AutoUpdate writes its whole list of deadlines at each look, so only the latest list counts (Deadlines), less the
        apps it took off since. EverDeadline says that the log shows a deadline at any time.
    .OUTPUTS
        An object with Read, Path, Reason, FirstUtc, LastUtc, CheckUtc, NoUpdate (AppID -> time), Deadlines (AppID -> Version, Utc),
        EverDeadline, HowToCheck and Channel (the latest the log shows, or nothing).
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseLiteralInitializerForHashtable', '', Justification = 'App IDs are compared ordinally; a literal is case-insensitive.')]
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Session)
    $done = $null
    if ($Session.Cache.TryGetValue('MacAppUpdateLook', [ref] $done)) { return $done }
    $null = Register-ITMacAppUpdateSource -Session $Session
    $log = $Session.Cache['MacAppUpdateLog']
    $ordinal = [System.StringComparer]::Ordinal
    $result = [pscustomobject]@{ Read = $log.Read; Path = $log.Path; Reason = $log.Reason; FirstUtc = $log.FirstUtc; LastUtc = $log.LastUtc; CheckUtc = $null; NoUpdate = (New-Object System.Collections.Hashtable ($ordinal)); Deadlines = (New-Object System.Collections.Hashtable ($ordinal)); EverDeadline = $false; HowToCheck = $null; Channel = $null }
    foreach ($record in (Get-ITSourceData -Session $Session -Name 'AppUpdate:AutoUpdate')) {
        switch -CaseSensitive -Regex ($record.Message) {
            '^LastUpdate Utc=' { $result.CheckUtc = $record.TimestampUtc; break }
            '^NoUpdate AppID=(\S+)$' { $result.NoUpdate[$Matches[1]] = $record.TimestampUtc; break }
            '^ForcedUpdateSchedule ' { $result.Deadlines.Clear(); break }
            '^ForcedUpdateRemoved AppID=(\S+)$' { $result.Deadlines.Remove($Matches[1]); break }
            '^ForcedUpdate AppID=(\S+) TargetVersion=(\S+) Utc=(\S+)$' {
                $app = $Matches[1]
                $version = $Matches[2]
                $utc = ConvertTo-ITUtcValue $Matches[3]
                if ($utc -is [datetime]) { $result.Deadlines[$app] = [pscustomobject]@{ Version = $version; Utc = $utc }; $result.EverDeadline = $true }
                break
            }
            '^FBA\.UpdateFound HowToCheck=(\w+)$' { $result.HowToCheck = $Matches[1]; break }
            ' TargetChannel=(\w+)$' { $result.Channel = $Matches[1]; break }
        }
    }
    $Session.Cache['MacAppUpdateLook'] = $result
    $result
}
