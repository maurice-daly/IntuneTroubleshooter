function Read-ITCmTraceLog {
    <#
    .SYNOPSIS
        Reads a CMTrace-format log, such as an Intune Management Extension log, into normalised events.
    .DESCRIPTION
        A record looks like:
            <![LOG[message]LOG]!><time="HH:mm:ss.fffffff" date="M-d-yyyy" component="" context="" type="" thread="" file="">
        The message can span lines, so records are found with a pattern over blocks of text rather than line by line.
        The file is read in blocks of -BufferChars characters; text after the last complete record is carried into the
        next block, so memory stays bounded whatever the file size. A record longer than a block is carried until it
        ends; only text longer than -MaxRecordChars (64 million characters by default) without a complete record is
        skipped, up to the last record start in it, and counted as malformed.

        Time is device local. When the time carries a bias ("+300"), UTC = local + bias minutes, the Windows convention,
        and the basis is Utc. Otherwise the device's time zone, given by -TimeZoneId, converts it; without one the UTC
        time is left empty and the basis is Unknown.

        Text that is not part of a complete record is counted as malformed and skipped. A record cut short by the next
        record (seen in real logs when two writers collide) counts as one malformed record; the record that follows it is
        kept. Warnings reports what was read but not recognised: a time zone this computer does not know, records whose
        time or date is not one (with the first), and type values other than 1, 2 and 3 (with their counts).

        The loop over records calls as few .NET methods as it can, because PowerShell 7.3 and later send every .NET method
        call made from script to the antimalware scan interface, which is slow and, as measured, one call at a time across
        runspaces (ADR-0005). Dates are parsed once per distinct date text and the time of day is added arithmetically;
        the time zone offset is worked out once per local hour, and only for hours with no daylight saving change in
        them. Anything else (an unusual date or time, an hour with a change) is converted record by record exactly as
        before. Texts that repeat (message, component, context, type, thread, file) are kept once per file, which saves
        memory.

        This function must not use module state: it also runs in parallel runspaces.
    .NOTES
        Regression: text without a complete record was skipped as soon as it was longer than one block (4 million
        characters), so a record longer than that was lost and counted as malformed. The IME logs the Win32 app policies
        it downloads as one record of JSON with every app's detection scripts in base64: 11.6 million characters for 262
        apps in package C, whose latest such record was lost.
    .OUTPUTS
        An object with Path, Events, Records, Malformed, Warnings and Error.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseLiteralInitializerForHashtable', '', Justification = 'These hashtables need ordinal, case-sensitive keys; a literal is case-insensitive.')]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string] $Path,
        [string] $TimeZoneId,
        [string] $Source = 'Log',
        [string] $SourceFile = $Path,
        [string] $Category,
        [string] $EventIdPrefix = $Source,
        [ValidateRange(4096, 1073741823)][int] $BufferChars = 4194304,
        [ValidateRange(4096, 1073741823)][int] $MaxRecordChars = 67108864
    )

    $warnings = New-Object 'System.Collections.Generic.List[string]'
    $timeZone = $null
    if ($TimeZoneId) {
        try { $timeZone = [System.TimeZoneInfo]::FindSystemTimeZoneById($TimeZoneId) }
        catch { $warnings.Add("The time zone '$(Format-ITFoundValue $TimeZoneId)' is not known on this computer ($($_.Exception.GetBaseException().Message)), so device-local times are not converted to UTC.") }
    }
    # Values the format does not define are counted, never guessed: a time or date that is not one (the record's
    # TimeBasis is then Unknown) and a type other than 1, 2 or 3 (its Severity is then Unknown). Kept per file, reported
    # in Warnings after the loop.
    $unreadTimes = 0
    $firstUnreadTime = $null
    $unknownTypes = New-Object System.Collections.Hashtable ([System.StringComparer]::Ordinal)
    $options = [System.Text.RegularExpressions.RegexOptions]'Singleline, Compiled, CultureInvariant'
    # The leading (?<!\s)\s* takes the white space before a record into the match, so the text between two matches is
    # either empty or holds something that is not white space (malformed). The look-behind keeps a long run of white
    # space from being scanned again from every position in it. Groups: 1 message, 2 time (3 hour, 4 minute, 5 second,
    # 6 fraction), 7 bias, 8 anything else in the time, 9 date, 10 component, 11 context, 12 type, 13 thread, 14 file.
    # The bias is [0-9], not \d: \d also matches the digits of other scripts, which [int] refuses. Such a bias is then
    # "anything else in the time" (group 8), so the record is kept and its time is counted as not recognised.
    $pattern = '(?<!\s)\s*<!\[LOG\[(.*?)\]LOG\]!><time="((\d{1,2}):(\d{2}):(\d{2})(?:\.(\d{1,7}))?)?([+-][0-9]{1,4})?([^"\r\n]*)" date="([^"\r\n]*)" component="([^"\r\n]*)" context="([^"\r\n]*)" type="([^"\r\n]*)" thread="([^"\r\n]*)" file="([^"\r\n]*)">'
    $regex = New-Object System.Text.RegularExpressions.Regex($pattern, $options, [timespan]::FromSeconds(30))
    $formats = [string[]]@('M-d-yyyy H:mm:ss.FFFFFFF', 'M-d-yyyy H:mm:ss')
    $dayFormat = 'M-d-yyyy H:mm:ss'
    $culture = [System.Globalization.CultureInfo]::InvariantCulture
    $styles = [System.Globalization.DateTimeStyles]::None
    $utcKind = [System.DateTimeKind]::Utc
    $zero = [datetime]::MinValue
    $utcZero = [datetime]::SpecifyKind($zero, $utcKind)
    $maxTicks = [datetime]::MaxValue.Ticks
    $fractionScale = [long[]]@(0, 1000000, 100000, 10000, 1000, 100, 10, 1)
    # Date text to midnight ([datetime]), $false when the date is invalid, or 'Parse' when the text is unusual and each
    # record is parsed in full. Local hour (ticks) to the UTC offset in ticks, or 'PerRecord'.
    $days = New-Object System.Collections.Hashtable ([System.StringComparer]::Ordinal)
    $offsets = @{}
    $texts = New-Object System.Collections.Hashtable ([System.StringComparer]::Ordinal)
    $template = [pscustomobject]@{
        PSTypeName        = 'IntuneTroubleshooter.Event'
        EventId           = $null
        TimestampUtc      = $null
        LocalTimestamp    = $null
        OriginalTimestamp = $null
        TimeBasis         = $null
        Source            = $Source
        Category          = $Category
        Operation         = $null
        CorrelationId     = $null
        ApplicationId     = $null
        ScriptId          = $null
        UserContext       = $null
        Severity          = $null
        Message           = $null
        SourceFile        = $SourceFile
        Record            = $null
        Data              = $null
    }

    $events = New-Object 'System.Collections.Generic.List[object]'
    $record = 0
    $malformed = 0
    $failure = $null
    $local = [datetime]::MinValue

    try {
        $reader = New-Object System.IO.StreamReader($Path, (New-Object System.Text.UTF8Encoding($false)), $true)
        try {
            $buffer = New-Object char[] $BufferChars
            $carry = ''
            $atEnd = $false
            while (-not $atEnd) {
                $read = $reader.ReadBlock($buffer, 0, $buffer.Length)
                $atEnd = $read -lt $buffer.Length
                $chunk = [string]::new($buffer, 0, $read)
                # Inside a record longer than a block, the text is not searched again until a record end arrives: each
                # search passes the whole text to .NET, which PowerShell 7.3 and later have AMSI scan (about 0.6 seconds
                # for 11.6 million characters of app policies). -match is PowerShell's own, so it is not scanned.
                if (-not $atEnd -and $carry.Length -ge $BufferChars -and $carry.Length + $read -le $MaxRecordChars -and
                    -not ($chunk -match '(?-i)\]LOG\]!>') -and -not ($carry -match '(?-i)\]LOG\]!>')) {
                    $carry = $carry + $chunk
                    continue
                }
                $text = $carry + $chunk
                $position = 0
                # Events are written to the output of this statement rather than added one by one, and the block's
                # events are kept even when reading it fails part way.
                $blockEvents = @(
                    try {
                        foreach ($match in $regex.Matches($text)) {
                            if ($match.Index -gt $position) { $malformed++ }
                            $position = $match.Index + $match.Length
                            $groups = $match.Groups
                            $message = $groups[1].Value
                            # (?-i) makes -match case-sensitive. Windows PowerShell 5.1 builds a new regular expression
                            # for every -cmatch, but caches those of -match.
                            if ($message -match '(?-i)<!\[LOG\[') {
                                $malformed++
                                $message = $message.Substring($message.LastIndexOf('<![LOG[', [System.StringComparison]::Ordinal) + 7)
                            }
                            $record++

                            $timeText = $groups[2].Value
                            $biasText = $groups[7].Value
                            $tail = $groups[8].Value
                            $dateText = $groups[9].Value
                            $utc = $null
                            $localTime = $null
                            $basis = 'Unknown'
                            if ($timeText -and -not $tail) {
                                $day = $days[$dateText]
                                if ($null -eq $day) {
                                    $day = 'Parse'
                                    if ($dateText -match '^[0-9]{1,2}-[0-9]{1,2}-[0-9]{4}$') {
                                        $day = $false
                                        if ([datetime]::TryParseExact("$dateText 0:00:00", $dayFormat, $culture, $styles, [ref] $local)) { $day = $local }
                                    }
                                    $days[$dateText] = $day
                                }
                                if ($day -is [datetime]) {
                                    # The pattern's \d also matches digits of other scripts, which [long] refuses and
                                    # TryParseExact does not accept either; those and out-of-range values take the full parse.
                                    $ticks = -1
                                    try {
                                        $hour = [long]$groups[3].Value
                                        $minute = [long]$groups[4].Value
                                        $second = [long]$groups[5].Value
                                        if ($hour -le 23 -and $minute -le 59 -and $second -le 59) {
                                            $ticks = $hour * 36000000000 + $minute * 600000000 + $second * 10000000
                                            $fraction = $groups[6].Value
                                            if ($fraction) { $ticks += [long]$fraction * $fractionScale[$fraction.Length] }
                                        }
                                    }
                                    catch { $ticks = -1 }
                                    if ($ticks -ge 0) { $localTime = $day + [timespan]$ticks }
                                    elseif ([datetime]::TryParseExact("$dateText $timeText", $formats, $culture, $styles, [ref] $local)) { $localTime = $local }
                                }
                                elseif ($day -is [string] -and [datetime]::TryParseExact("$dateText $timeText", $formats, $culture, $styles, [ref] $local)) {
                                    $localTime = $local
                                }

                                if ($null -ne $localTime) {
                                    if ($biasText) {
                                        if ($localTime.Year -gt 1 -and $localTime.Year -lt 9999) { $utc = $utcZero + [timespan]($localTime.Ticks + ([long][int]$biasText) * 600000000); $basis = 'Utc' }
                                        else {
                                            # In year 1 or 9999 the bias can take the time out of the range of a date
                                            # (which would end the reading of the file). Such a time is not one: the
                                            # record is kept, and its time is counted as not recognised below.
                                            $biased = $localTime.Ticks + ([long][int]$biasText) * 600000000
                                            if ($biased -ge 0 -and $biased -le $maxTicks) { $utc = $utcZero + [timespan]$biased; $basis = 'Utc' }
                                            else { $localTime = $null }
                                        }
                                    }
                                    elseif ($null -ne $timeZone) {
                                        $hourStart = $localTime.Ticks - $localTime.Ticks % 36000000000
                                        $offset = $offsets[$hourStart]
                                        if ($null -eq $offset) {
                                            # One offset serves the hour when both its ends have it and neither is
                                            # ambiguous or invalid: a daylight saving change inside it would differ.
                                            $offset = 'PerRecord'
                                            $first = $zero + [timespan]$hourStart
                                            $last = $zero + [timespan]($hourStart + 35999999999)
                                            if ($first.Year -gt 1 -and $last.Year -lt 9999 -and
                                                -not ($timeZone.IsAmbiguousTime($first) -or $timeZone.IsInvalidTime($first) -or
                                                    $timeZone.IsAmbiguousTime($last) -or $timeZone.IsInvalidTime($last))) {
                                                $firstOffset = $first.Ticks - [System.TimeZoneInfo]::ConvertTimeToUtc($first, $timeZone).Ticks
                                                if ($firstOffset -eq $last.Ticks - [System.TimeZoneInfo]::ConvertTimeToUtc($last, $timeZone).Ticks) { $offset = $firstOffset }
                                            }
                                            $offsets[$hourStart] = $offset
                                        }
                                        if ($offset -is [long]) {
                                            $utc = $utcZero + [timespan]($localTime.Ticks - $offset)
                                            $basis = 'DeviceTimeZone'
                                        }
                                        elseif ($timeZone.IsAmbiguousTime($localTime) -or $timeZone.IsInvalidTime($localTime)) {
                                            $utc = [datetime]::SpecifyKind($localTime - $timeZone.BaseUtcOffset, $utcKind)
                                            $basis = 'Ambiguous'
                                        }
                                        else {
                                            $utc = [System.TimeZoneInfo]::ConvertTimeToUtc($localTime, $timeZone)
                                            $basis = 'DeviceTimeZone'
                                        }
                                    }
                                }
                            }
                            if ($null -eq $localTime) {
                                $unreadTimes++
                                if ($null -eq $firstUnreadTime) { $firstUnreadTime = "record $record`: time=""$(Format-ITFoundValue "$timeText$biasText$tail")"" date=""$(Format-ITFoundValue $dateText)""" }
                            }

                            # Texts that repeat (message, component, context, type, thread, file) are kept once per file:
                            # each record refers to the first copy instead of holding its own.
                            $shared = $texts[$message]
                            if ($null -eq $shared) { $texts[$message] = $message } else { $message = $shared }
                            $component = $groups[10].Value
                            $shared = $texts[$component]
                            if ($null -eq $shared) { $texts[$component] = $component } else { $component = $shared }
                            $context = $groups[11].Value
                            $shared = $texts[$context]
                            if ($null -eq $shared) { $texts[$context] = $context } else { $context = $shared }
                            $type = $groups[12].Value
                            $shared = $texts[$type]
                            if ($null -eq $shared) { $texts[$type] = $type } else { $type = $shared }
                            $thread = $groups[13].Value
                            $shared = $texts[$thread]
                            if ($null -eq $shared) { $texts[$thread] = $thread } else { $thread = $shared }
                            $file = $groups[14].Value
                            $shared = $texts[$file]
                            if ($null -eq $shared) { $texts[$file] = $file } else { $file = $shared }
                            $severity = 'Unknown'
                            if ($type -eq '1') { $severity = 'Information' } elseif ($type -eq '2') { $severity = 'Warning' } elseif ($type -eq '3') { $severity = 'Error' }
                            else { $unknownTypes[$type] = 1 + [int]$unknownTypes[$type] }
                            # A copy of a prepared object is much cheaper to make than a new one with the same properties.
                            $item = $template.PSObject.Copy()
                            $item.EventId = "$EventIdPrefix#$record"
                            $item.TimestampUtc = $utc
                            $item.LocalTimestamp = $localTime
                            $item.OriginalTimestamp = "$dateText $timeText$biasText$tail"
                            $item.TimeBasis = $basis
                            $item.Severity = $severity
                            $item.Message = $message
                            $item.Record = $record
                            $item.Data = @{
                                Component = $component
                                Context   = $context
                                Type      = $type
                                Thread    = $thread
                                File      = $file
                            }
                            $item
                        }
                    }
                    catch { $failure = $_.Exception.GetBaseException().Message }
                )
                $events.AddRange($blockEvents)
                if ($null -ne $failure) { break }
                $carry = $text.Substring($position)
                if (-not $atEnd -and $carry.Length -gt $BufferChars -and $carry.Length -gt $MaxRecordChars) {
                    # No complete record in more than MaxRecordChars: skip to the last record start so the buffer cannot
                    # grow without end. A record longer than a block (but not than MaxRecordChars) is carried until it ends.
                    $start = $carry.LastIndexOf('<![LOG[', [System.StringComparison]::Ordinal)
                    if ($start -le 0) { $start = $carry.Length }
                    $malformed++
                    $carry = $carry.Substring($start)
                }
            }
            if ($null -eq $failure -and -not [string]::IsNullOrWhiteSpace($carry)) { $malformed++ }
        }
        finally { $reader.Dispose() }
    }
    catch {
        $failure = $_.Exception.GetBaseException().Message
    }
    if ($unreadTimes) { $warnings.Add("$unreadTimes record(s) have a time or date that is not recognised, so their time is unknown; the first: $firstUnreadTime.") }
    foreach ($type in @($unknownTypes.Keys | Sort-Object)) {
        $warnings.Add("Unrecognised record type '$(Format-ITFoundValue $type)' in $($unknownTypes[$type]) record(s), shown as Severity Unknown.")
    }

    [pscustomobject]@{
        Path      = $SourceFile
        Events    = $events.ToArray()
        Records   = $record
        Malformed = $malformed
        Warnings  = $warnings.ToArray()
        Error     = $failure
    }
}
