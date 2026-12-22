function Read-ITEventLogFile {
    <#
    .SYNOPSIS
        Reads an exported Windows event log (.evtx) into normalised events, optionally only some event IDs.
    .DESCRIPTION
        Uses the Windows event log reader with an XPath filter built from integers only. Event messages are not read:
        they depend on the analysis computer having the same event provider and language. Rules use the event ID and the
        named data fields instead, which are in Data.Fields.

        Data holds EventID, Provider, Channel, Level, Task, Opcode, Keywords, ProcessId, ThreadId and Fields. Fields maps
        each <Data Name='x'> to its text. Unnamed <Data> elements are named by position from '1'. For events written with
        <UserData>, the child elements of its first element are used.

        Level maps to Severity as Windows defines it (1 Critical, 2 Error, 3 Warning, 4 Information, 5 Verbose); level 0
        (LogAlways) is shown as Information, as Event Viewer does. Any other level, or none, is Severity Unknown and is
        counted in Warnings. Time is UTC from the record. Record is the EventRecordID. Warnings also gives the reason
        the first unreadable record failed, and why the log's record count or first or last record could not be read.

        This function must not use module state: it also runs in parallel runspaces.
    .OUTPUTS
        An object with Path, Events, Records (records read), Malformed, Warnings, Error, and LogRecords, LogFirstUtc and
        LogLastUtc, which describe the whole log whatever the filter.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseLiteralInitializerForHashtable', '', Justification = 'These hashtables need ordinal, case-sensitive keys; a literal is case-insensitive.')]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string] $Path,
        [int[]] $EventId,
        [string] $Source = 'EventLog',
        [string] $SourceFile = $Path,
        [string] $Category,
        [string] $EventIdPrefix = $Source,
        [ValidateRange(0, [int]::MaxValue)][int] $MaxEvents = 0
    )

    $query = '*'
    # Not 'if ($EventId)': event ID 0 is a real ID, and an array holding only 0 is false.
    if ($null -ne $EventId -and $EventId.Count -gt 0) {
        $query = '*[System[(' + ((@($EventId | Sort-Object -Unique) | ForEach-Object { 'EventID=' + [int]$_ }) -join ' or ') + ')]]'
    }
    $levels = @{ 0 = 'Information'; 1 = 'Critical'; 2 = 'Error'; 3 = 'Warning'; 4 = 'Information'; 5 = 'Verbose' }
    $read = [object[]]@()
    $malformed = 0
    $count = 0
    $failure = $null
    $pathType = [System.Diagnostics.Eventing.Reader.PathType]::FilePath
    $settings = New-Object System.Xml.XmlReaderSettings
    $settings.DtdProcessing = [System.Xml.DtdProcessing]::Prohibit
    $settings.XmlResolver = $null
    # Most events hold only <Data Name='x'>text</Data> elements. Those are read with this pattern, which is several times
    # faster than an XML document; anything else (UserData, entities, other elements) is read as XML. The value is
    # matched as white space then, optionally, the rest from its first other character (group t), so a value that is
    # only white space shows as t not matched; the value matched is the same as [^<&]*.
    $dataPattern = New-Object System.Text.RegularExpressions.Regex("\G\s*<Data(?: Name='(?<n>[^'<>&]*)')?\s*(?:/>|>(?<v>\s*(?:(?<t>[^<&\s])[^<&]*)?)</Data>)", [System.Text.RegularExpressions.RegexOptions]::CultureInvariant)

    # The whole log's size and period, whatever the filter, so coverage describes the log and not the query.
    $logRecords = $null
    $logFirst = $null
    $logLast = $null
    $warnings = New-Object 'System.Collections.Generic.List[string]'
    try { $logRecords = [System.Diagnostics.Eventing.Reader.EventLogSession]::GlobalSession.GetLogInformation($Path, $pathType).RecordCount }
    catch { $warnings.Add("The log's record count could not be read: $($_.Exception.GetBaseException().Message)") }
    foreach ($reverse in $false, $true) {
        try {
            $edgeQuery = New-Object System.Diagnostics.Eventing.Reader.EventLogQuery($Path, $pathType, '*')
            $edgeQuery.ReverseDirection = $reverse
            $edgeReader = New-Object System.Diagnostics.Eventing.Reader.EventLogReader($edgeQuery)
            try {
                $edge = $edgeReader.ReadEvent()
                if ($null -ne $edge) {
                    try {
                        $edgeTime = $edge.TimeCreated
                        if ($null -ne $edgeTime) {
                            if ($reverse) { $logLast = $edgeTime.ToUniversalTime() } else { $logFirst = $edgeTime.ToUniversalTime() }
                        }
                    }
                    finally { $edge.Dispose() }
                }
            }
            finally { $edgeReader.Dispose() }
        }
        catch { $warnings.Add("The $(if ($reverse) { 'last' } else { 'first' }) record of the log could not be read, so the log's period may be incomplete: $($_.Exception.GetBaseException().Message)") }
    }
    # Values Windows does not define are counted, never guessed: a level other than 0 to 5 (Severity Unknown). The first
    # record that could not be read is kept with its reason. Reported in Warnings after the loop.
    $unknownLevels = @{}
    $firstUnread = $null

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
    $texts = New-Object System.Collections.Hashtable ([System.StringComparer]::Ordinal)
    $nameGroup = $dataPattern.GroupNumberFromName('n')
    $valueGroup = $dataPattern.GroupNumberFromName('v')
    $textGroup = $dataPattern.GroupNumberFromName('t')
    # Patterns for -match start with (?-i), so they are case-sensitive: -cmatch would give the same result, but Windows
    # PowerShell 5.1 builds a new regular expression for every -cmatch, and caches those of -match.

    try {
        $eventQuery = New-Object System.Diagnostics.Eventing.Reader.EventLogQuery($Path, $pathType, $query)
        $reader = New-Object System.Diagnostics.Eventing.Reader.EventLogReader($eventQuery)
        try {
            # Events are written to the output of this statement rather than added one by one (few .NET method calls per
            # record: see Read-ITCmTraceLog), and those read before a failure are kept.
            $read = @(
                try {
                    while ($null -ne ($record = $reader.ReadEvent())) {
                        try {
                            $count++
                            $xmlText = $record.ToXml()
                            $fields = $null

                            # The first <EventData> and the first </EventData> after it.
                            if ($xmlText -match '(?-i)<EventData>([^<]*(?:<(?!/EventData>)[^<]*)*)</EventData>') {
                                $inner = $Matches[1]
                                $hasReturn = $inner -match '\r'
                                $quick = [ordered]@{}
                                $position = 0
                                $consumed = 0
                                foreach ($match in $dataPattern.Matches($inner)) {
                                    $position++
                                    $groups = $match.Groups
                                    $name = $groups[$nameGroup].Value
                                    if (-not $name) { $name = [string]$position }
                                    # As an XML document reads it: line breaks become LF and whitespace alone is no text.
                                    $value = ''
                                    if ($groups[$textGroup].Success) {
                                        $value = $groups[$valueGroup].Value
                                        if ($hasReturn) { $value = $value -replace '\r\n?', "`n" }
                                    }
                                    $shared = $texts[$name]
                                    if ($null -eq $shared) { $texts[$name] = $name } else { $name = $shared }
                                    $shared = $texts[$value]
                                    if ($null -eq $shared) { $texts[$value] = $value } else { $value = $shared }
                                    $quick[$name] = $value
                                    $consumed = $match.Index + $match.Length
                                }
                                if ($consumed -eq $inner.Length -or $inner.Substring($consumed).Trim().Length -eq 0) { $fields = $quick }
                            }
                            elseif ($xmlText -notmatch '(?-i)<EventData|<UserData') { $fields = [ordered]@{} }

                            if ($null -eq $fields) {
                                $fields = [ordered]@{}
                                $document = New-Object System.Xml.XmlDocument
                                $document.XmlResolver = $null
                                $xmlReader = [System.Xml.XmlReader]::Create((New-Object System.IO.StringReader($xmlText)), $settings)
                                try { $document.Load($xmlReader) } finally { $xmlReader.Dispose() }
                                $eventData = $document.DocumentElement['EventData']
                                if ($null -ne $eventData) {
                                    $position = 0
                                    foreach ($node in $eventData.ChildNodes) {
                                        if ($node.NodeType -ne [System.Xml.XmlNodeType]::Element -or $node.LocalName -ne 'Data') { continue }
                                        $position++
                                        $name = $node.GetAttribute('Name')
                                        if (-not $name) { $name = [string]$position }
                                        $fields[$name] = $node.InnerText
                                    }
                                }
                                else {
                                    $userData = $document.DocumentElement['UserData']
                                    if ($null -ne $userData -and $null -ne $userData.FirstChild) {
                                        foreach ($node in $userData.FirstChild.ChildNodes) {
                                            if ($node.NodeType -eq [System.Xml.XmlNodeType]::Element) { $fields[$node.LocalName] = $node.InnerText }
                                        }
                                    }
                                }
                            }

                            $timeText = $null
                            if ($xmlText -match "(?-i)SystemTime='([^']*)'") { $timeText = $Matches[1] }
                            # Plain if statements rather than $(if ...): Windows PowerShell 5.1 runs each $( ) as a pipeline.
                            $created = $record.TimeCreated
                            $utc = $null
                            if ($null -ne $created) { $utc = $created.ToUniversalTime() }
                            # Texts that repeat are kept once per file, as in Read-ITCmTraceLog.
                            $correlation = $null
                            $activity = $record.ActivityId
                            if ($null -ne $activity) {
                                $correlation = $activity.ToString('B').ToUpperInvariant()
                                $shared = $texts[$correlation]
                                if ($null -eq $shared) { $texts[$correlation] = $correlation } else { $correlation = $shared }
                            }
                            $userText = $null
                            $user = $record.UserId
                            if ($null -ne $user) { $userText = $user.Value }
                            if ($null -ne $userText) {
                                $shared = $texts[$userText]
                                if ($null -eq $shared) { $texts[$userText] = $userText } else { $userText = $shared }
                            }
                            $provider = $record.ProviderName
                            if ($null -ne $provider) {
                                $shared = $texts[$provider]
                                if ($null -eq $shared) { $texts[$provider] = $provider } else { $provider = $shared }
                            }
                            $channel = $record.LogName
                            if ($null -ne $channel) {
                                $shared = $texts[$channel]
                                if ($null -eq $shared) { $texts[$channel] = $channel } else { $channel = $shared }
                            }
                            $level = $record.Level
                            $levelNumber = $null
                            $severity = 'Unknown'
                            if ($null -ne $level) {
                                $levelNumber = [int]$level
                                $levelName = $levels[$levelNumber]
                                if ($levelName) { $severity = $levelName } else { $unknownLevels[[string]$levelNumber] = 1 + [int]$unknownLevels[[string]$levelNumber] }
                            }
                            else { $unknownLevels['(none)'] = 1 + [int]$unknownLevels['(none)'] }
                            $recordId = $record.RecordId
                            $task = $record.Task
                            if ($null -ne $task) { $task = [int]$task }
                            $opcode = $record.Opcode
                            if ($null -ne $opcode) { $opcode = [int]$opcode }

                            $item = $template.PSObject.Copy()
                            $item.EventId = "$EventIdPrefix#$recordId"
                            $item.TimestampUtc = $utc
                            $item.OriginalTimestamp = $timeText
                            if ($null -ne $utc) { $item.TimeBasis = 'Utc' } else { $item.TimeBasis = 'Unknown' }
                            $item.CorrelationId = $correlation
                            $item.UserContext = $userText
                            $item.Severity = $severity
                            if ($null -ne $recordId) { $item.Record = [long]$recordId }
                            $item.Data = @{
                                EventID   = $record.Id
                                Provider  = $provider
                                Channel   = $channel
                                Level     = $levelNumber
                                Task      = $task
                                Opcode    = $opcode
                                Keywords  = $record.Keywords
                                ProcessId = $record.ProcessId
                                ThreadId  = $record.ThreadId
                                Fields    = $fields
                            }
                            $item
                        }
                        catch {
                            $malformed++
                            if ($null -eq $firstUnread) { $firstUnread = "record $count`: $($_.Exception.GetBaseException().Message)" }
                        }
                        finally { $record.Dispose() }
                        if ($MaxEvents -gt 0 -and $count -ge $MaxEvents) { break }
                    }
                }
                catch { $failure = $_.Exception.GetBaseException().Message }
            )
        }
        finally { $reader.Dispose() }
    }
    catch { $failure = $_.Exception.GetBaseException().Message }
    if ($null -ne $firstUnread) { $warnings.Add("$malformed record(s) could not be read; the first: $firstUnread") }
    foreach ($level in @($unknownLevels.Keys | Sort-Object)) {
        $warnings.Add("Unrecognised event level $level in $($unknownLevels[$level]) record(s), shown as Severity Unknown.")
    }

    [pscustomobject]@{
        Path        = $SourceFile
        Events      = $read
        Records     = $count
        Malformed   = $malformed
        Warnings    = $warnings.ToArray()
        Error       = $failure
        LogRecords  = $logRecords
        LogFirstUtc = $logFirst
        LogLastUtc  = $logLast
    }
}
