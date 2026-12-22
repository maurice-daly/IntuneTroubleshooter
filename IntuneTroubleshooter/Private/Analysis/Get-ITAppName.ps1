function Get-ITAppNameIndex {
    <#
    .SYNOPSIS
        The display names of Win32 and Store apps, from the app policy lists the Intune Management Extension logs when
        it downloads them ('Get policies = [...]').
    .DESCRIPTION
        The agent logs the Win32 and Store app policies it receives as one record holding a JSON list, one object per
        app, which starts {"Id":"<app ID>","Name":"<display name>",...}. Seen in AppWorkload.log in packages A, B and C
        (agent versions that write AppWorkload.log). Older agents wrote the app workload to IntuneManagementExtension.log,
        so that log is read too (no such record is in the IntuneManagementExtension.log of A, B or C). Records are found
        in IME:AppWorkload and IME:IntuneManagementExtension (each with all its copies, merged by the session) by a
        message that starts with 'Get policies = ' (case-sensitive), after any bracketed tags such as '[Win32App] '. The
        agent writes the list right after it, so anything else there is reported as below.

        Each record is read on its own. A record whose text is not JSON is listed in Unreadable with its file, record
        number and the reader's message, and its apps get no name from it. A list, item, Id or Name of a kind the agent
        does not write is added to the analysis's unrecognised values with what was found, the file and the record
        (pattern 'appNames.policyList'), and the rest of the record is read. Fields other than Id and Name are not read.
        A name is never made up: a policy whose Name is null, empty or not text gives no name.

        The JSON holds every app's detection and requirement scripts in base64, so one record can hold millions of
        characters: 11.6 million for 262 apps in package C. Records with the same text are read once. On PowerShell 7 the
        text is read by Newtonsoft.Json's JToken in one call (about 50 ms for that record), because ConvertFrom-ITJson
        reads it token by token in script (2.8 seconds); on Windows PowerShell 5.1 ConvertFrom-ITJson is ConvertFrom-Json
        (147 ms). The text is never passed to a .NET method from script (see Read-ITAppPolicyList).
        Only two strings are taken from each policy, which both readers give alike for standard JSON; they can differ
        only outside it (comments, for example, which JToken skips and 5.1 refuses), and the agent writes standard JSON.
    .OUTPUTS
        IntuneTroubleshooter.AppNameIndex: ByApp (app ID in lower case -> list of sightings, each with Name (empty when
        the policy gives none), Source, SourceFile, Record, TimeUtc, TimeBasis and Key, the order of log time), Records
        (policy list records found), Read, Unreadable (Source, SourceFile, Record, Message), AppsListed, LatestUtc and
        Sources (the logs that hold a record).
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseLiteralInitializerForHashtable', '', Justification = 'App IDs and JSON texts are compared ordinally; a literal is case-insensitive.')]
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Session, [Parameter(Mandatory)] $Context)
    $byApp = New-Object System.Collections.Hashtable ([System.StringComparer]::Ordinal)
    $parsedByText = New-Object System.Collections.Hashtable ([System.StringComparer]::Ordinal)
    $unreadable = [System.Collections.Generic.List[object]]::new()
    $sources = [System.Collections.Generic.List[string]]::new()
    $recordCount = 0
    $readCount = 0
    $latest = $null
    $latestKey = [decimal]-1
    # Case-sensitive, anchored at the start of the message, so the test fails at once on every other record.
    $prefix = '(?-i)^(?:\[[^\]\r\n]{1,60}\] ?)*Get policies = '
    $rank = 0
    foreach ($sourceName in 'IME:AppWorkload', 'IME:IntuneManagementExtension') {
        $rank++
        $records = $null
        try { $records = Get-ITSourceData -Session $Session -Name $sourceName }
        catch {
            $Context.Limits.Add("App names: $sourceName could not be read, so the app policy lists in it are not used: $(Format-ITFoundValue $_.Exception.GetBaseException().Message 300)")
            continue
        }
        if ($null -eq $records) { continue }
        # The test is written out in the loop (one per record), and the hits are the loop's output (docs/DEVELOPING.md).
        $hits = @(
            $seq = -1
            foreach ($record in $records) {
                $seq++
                $message = $record.Message
                if ($null -eq $message -or -not ($message -match $prefix)) { continue }
                [pscustomobject]@{ Record = $record; Seq = $seq; Skip = $Matches[0].Length }
            }
        )
        if ($hits.Count -eq 0) { continue }
        $sources.Add($sourceName)
        foreach ($hit in $hits) {
            $recordCount++
            $record = $hit.Record
            $where = "$($record.SourceFile), record $($record.Record)"
            # Keyed by the whole message, which the events already hold; the list is cut from it only to be read.
            $list = $parsedByText[$record.Message]
            if ($null -eq $list) {
                $list = Read-ITAppPolicyList -Text $record.Message.Substring($hit.Skip)
                $parsedByText[$record.Message] = $list
            }
            if ($list.Error) {
                $unreadable.Add([pscustomobject]@{ Source = $sourceName; SourceFile = $record.SourceFile; Record = $record.Record; Message = $list.Error })
                continue
            }
            $readCount++
            foreach ($problem in $list.Problems) {
                $Context.Index.Unrecognised.Add([pscustomobject]@{ Pattern = 'appNames.policyList'; Field = $problem.Field; Value = "$($problem.Value) ($where)"; Source = $sourceName; Flow = 'win32App' })
            }
            $time = $record.TimestampUtc
            if ($null -eq $time) { $time = $record.LocalTimestamp }
            $ticks = $(if ($null -ne $time) { $time.Ticks } else { [long]0 })
            # Log time, then the reading order: the source, then the record's place in it.
            $key = [decimal]$ticks * 1000000000 + $rank * 10000000 + $hit.Seq
            if ($key -gt $latestKey) { $latestKey = $key; $latest = $record.TimestampUtc }
            foreach ($policy in $list.Policies) {
                if (-not $policy.Id) { continue }
                $sightings = $byApp[$policy.Id]
                if ($null -eq $sightings) { $sightings = [System.Collections.Generic.List[object]]::new(); $byApp[$policy.Id] = $sightings }
                $sightings.Add([pscustomobject]@{ Name = $policy.Name; Source = $sourceName; SourceFile = $record.SourceFile; Record = $record.Record; TimeUtc = $record.TimestampUtc; TimeBasis = $record.TimeBasis; Key = $key })
            }
        }
    }
    # A record that cannot be read is a limit with its place; the first five are named, the rest counted.
    for ($i = 0; $i -lt $unreadable.Count -and $i -lt 5; $i++) {
        $entry = $unreadable[$i]
        $Context.Limits.Add("App names: the app policy list in $($entry.SourceFile), record $($entry.Record) ($($entry.Source)) could not be read, so the names in it are not used: $(Format-ITFoundValue $entry.Message 300)")
    }
    if ($unreadable.Count -gt 5) { $Context.Limits.Add("App names: $($unreadable.Count - 5) more app policy list records could not be read (the first five are named above).") }
    [pscustomobject]@{
        PSTypeName = 'IntuneTroubleshooter.AppNameIndex'
        ByApp      = $byApp
        Records    = $recordCount
        Read       = $readCount
        Unreadable = $unreadable.ToArray()
        AppsListed = $byApp.Count
        LatestUtc  = $latest
        Sources    = [string[]]$sources.ToArray()
    }
}

function Read-ITAppPolicyList {
    <#
    .SYNOPSIS
        The Id and Name of each app policy in the JSON list of one 'Get policies' record, and what in it is not as the
        agent writes it.
    .DESCRIPTION
        See Get-ITAppNameIndex for the reader of each edition. The list must be a JSON list of objects. An Id must be
        text holding a GUID (kept in lower case); a Name text or null. Property names are compared case-sensitively on
        both editions. A value of another kind is a problem named by its kind ('a number', 'an object'), never by its
        text, so the problem reads the same on both editions; text is quoted through Format-ITFoundValue.
    .OUTPUTS
        An object with Error (why the text is not JSON, or empty), Policies (Id and Name of each object, either empty
        when not usable) and Problems (Field and Value).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyString()][string] $Text)
    $problems = [System.Collections.Generic.List[object]]::new()
    $items = $null
    $rootKind = $null
    # The text is never passed to a .NET method: PowerShell 7.3 and later have AMSI scan every argument of one, which
    # took 0.6 seconds for the 11.6 million characters of package C. Operators and casts are not scanned.
    # The readers differ on empty text (5.1 gives null, JToken an error), so it is told apart first.
    if ($Text -notmatch '\S') { return [pscustomobject]@{ Error = 'There is no text after ''Get policies = ''.'; Policies = @(); Problems = @() } }
    if ($PSVersionTable.PSEdition -eq 'Core') {
        # Loads Newtonsoft.Json if PowerShell has not yet needed it (as ConvertFrom-ITJson does).
        if (-not ('Newtonsoft.Json.Linq.JToken' -as [type])) { $null = '{}' | ConvertFrom-Json }
        try {
            $reader = [Newtonsoft.Json.JsonTextReader]::new([System.IO.StringReader]$Text)
            $reader.DateParseHandling = [Newtonsoft.Json.DateParseHandling]::None
            $reader.MaxDepth = 101
            $root = [Newtonsoft.Json.Linq.JToken]::ReadFrom($reader)
            # Anything but white space after the list is an error of the reader.
            $null = $reader.Read()
        }
        catch { return [pscustomobject]@{ Error = (Format-ITFoundValue $_.Exception.GetBaseException().Message 300); Policies = @(); Problems = @() } }
        $rootKind = Get-ITJsonTokenKind $root
        if ($rootKind -eq 'a list') {
            $items = @(foreach ($item in $root) {
                    $kind = Get-ITJsonTokenKind $item
                    if ($kind -ne 'an object') { [pscustomobject]@{ Kind = $kind }; continue }
                    $id = $item['Id']
                    $name = $item['Name']
                    [pscustomobject]@{
                        Kind     = $kind
                        IdKind   = $(if ($null -eq $id) { 'missing' } else { Get-ITJsonTokenKind $id })
                        Id       = $(if ($null -ne $id -and $id.Type -eq 'String') { [string]$id.Value } else { $null })
                        NameKind = $(if ($null -eq $name) { 'missing' } else { Get-ITJsonTokenKind $name })
                        Name     = $(if ($null -ne $name -and $name.Type -eq 'String') { [string]$name.Value } else { $null })
                    }
                })
        }
    }
    else {
        $root = $null
        try { $root = ConvertFrom-ITJson -Text $Text }
        catch { return [pscustomobject]@{ Error = (Format-ITFoundValue $_.Exception.GetBaseException().Message 300); Policies = @(); Problems = @() } }
        $rootKind = Get-ITJsonValueKind $root
        if ($rootKind -eq 'a list') {
            $items = @(foreach ($item in $root) {
                    $kind = Get-ITJsonValueKind $item
                    if ($kind -ne 'an object') { [pscustomobject]@{ Kind = $kind }; continue }
                    # Exact names only: PowerShell looks properties up without regard to case.
                    $id = $item.PSObject.Properties['Id']
                    if ($null -ne $id -and $id.Name -cne 'Id') { $id = $null }
                    $name = $item.PSObject.Properties['Name']
                    if ($null -ne $name -and $name.Name -cne 'Name') { $name = $null }
                    [pscustomobject]@{
                        Kind     = $kind
                        IdKind   = $(if ($null -eq $id) { 'missing' } else { Get-ITJsonValueKind $id.Value })
                        Id       = $(if ($null -ne $id -and $id.Value -is [string]) { $id.Value } else { $null })
                        NameKind = $(if ($null -eq $name) { 'missing' } else { Get-ITJsonValueKind $name.Value })
                        Name     = $(if ($null -ne $name -and $name.Value -is [string]) { $name.Value } else { $null })
                    }
                })
        }
    }
    if ($rootKind -ne 'a list') {
        $problems.Add([pscustomobject]@{ Field = 'list'; Value = "$rootKind, not a list" })
        return [pscustomobject]@{ Error = $null; Policies = @(); Problems = $problems.ToArray() }
    }
    $policies = @(foreach ($item in $items) {
            if ($item.Kind -ne 'an object') {
                $problems.Add([pscustomobject]@{ Field = 'policy'; Value = "an item that is $($item.Kind), not an object" })
                continue
            }
            $appId = $null
            if ($item.IdKind -ne 'text') { $problems.Add([pscustomobject]@{ Field = 'Id'; Value = $(if ($item.IdKind -eq 'missing') { 'missing' } else { $item.IdKind }) }) }
            elseif ($item.Id -match '^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$') { $appId = $item.Id.ToLowerInvariant() }
            else { $problems.Add([pscustomobject]@{ Field = 'Id'; Value = "'$(Format-ITFoundValue $item.Id)', not a GUID" }) }
            $forApp = $(if ($appId) { ", for app $appId" } else { '' })
            $appName = $null
            if ($item.NameKind -eq 'text') { if ($item.Name.Trim()) { $appName = $item.Name } }
            elseif ($item.NameKind -eq 'missing') { $problems.Add([pscustomobject]@{ Field = 'Name'; Value = "missing$forApp" }) }
            elseif ($item.NameKind -ne 'null') { $problems.Add([pscustomobject]@{ Field = 'Name'; Value = "$($item.NameKind)$forApp" }) }
            [pscustomobject]@{ Id = $appId; Name = $appName }
        })
    [pscustomobject]@{ Error = $null; Policies = $policies; Problems = $problems.ToArray() }
}

function Get-ITJsonTokenKind {
    <#
    .SYNOPSIS
        The kind of a Newtonsoft.Json token, in the words of Get-ITJsonValueKind ('text', 'null', 'a number', ...).
    #>
    param($Token)
    if ($null -eq $Token) { return 'null' }
    # A JObject is dynamic: PowerShell reads $token.Type as the JSON property 'Type' (null here), so it is told by its
    # class. Lists and values give their own Type.
    if ($Token -is [Newtonsoft.Json.Linq.JObject]) { return 'an object' }
    switch ([string]$Token.Type) {
        'String' { return 'text' }
        'Null' { return 'null' }
        'Integer' { return 'a number' }
        'Float' { return 'a number' }
        'Boolean' { return 'true or false' }
        'Object' { return 'an object' }
        'Array' { return 'a list' }
    }
    "a value of type $([string]$Token.Type)"
}

function Get-ITJsonValueKind {
    <#
    .SYNOPSIS
        The kind of a value that ConvertFrom-ITJson gave: 'text', 'null', 'a number', 'true or false', 'an object' or
        'a list'.
    #>
    param($Value)
    if ($null -eq $Value) { return 'null' }
    if ($Value -is [string]) { return 'text' }
    if ($Value -is [bool]) { return 'true or false' }
    if ($Value -is [int] -or $Value -is [long] -or $Value -is [decimal] -or $Value -is [double]) { return 'a number' }
    if ($Value -is [System.Collections.IList]) { return 'a list' }
    if ($Value -is [System.Management.Automation.PSCustomObject]) { return 'an object' }
    "a value of type $($Value.GetType().Name)"
}

function Resolve-ITAppName {
    <#
    .SYNOPSIS
        The name of one app from the name index: the latest record (by log time, then reading order) whose policy gives
        a name; the other names the same ID had, each with its latest record, newest first; or why there is no name.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseLiteralInitializerForHashtable', '', Justification = 'Names are compared ordinally, so a change of case is another name; a literal is case-insensitive.')]
    [CmdletBinding()]
    param([Parameter(Mandatory)][string] $AppId, [Parameter(Mandatory)] $Index)
    $sightings = $Index.ByApp[$AppId]
    $chosen = $null
    if ($null -ne $sightings) {
        foreach ($sighting in $sightings) { if ($sighting.Name -and ($null -eq $chosen -or $sighting.Key -gt $chosen.Key)) { $chosen = $sighting } }
    }
    $reason = $null
    if ($null -eq $chosen) {
        $notRead = $(if ($Index.Unreadable.Count -gt 0) { " $($Index.Unreadable.Count) could not be read (see Limits)." } else { '' })
        if ($Index.Records -eq 0) { $reason = 'The IME logs in the package hold no app policy list (''Get policies''), where the agent logs app names.' }
        elseif ($Index.Read -eq 0) { $reason = "The app policy lists in the package could not be read (see Limits)." }
        elseif ($null -eq $sightings) { $reason = "None of the $($Index.Read) app policy lists read from the IME logs lists this app.$notRead" }
        else { $reason = "The app policy lists that hold this app give it no name (Name is null or empty).$notRead" }
    }
    # Other names: the latest record of each name other than the chosen one (names compared ordinally, so a change of
    # case is another name), newest first, then by name.
    $others = New-Object System.Collections.Hashtable ([System.StringComparer]::Ordinal)
    if ($null -ne $chosen) {
        foreach ($sighting in $sightings) {
            if (-not $sighting.Name -or [string]::Equals($sighting.Name, $chosen.Name, [System.StringComparison]::Ordinal)) { continue }
            $known = $others[$sighting.Name]
            if ($null -eq $known -or $sighting.Key -gt $known.Key) { $others[$sighting.Name] = $sighting }
        }
    }
    $otherList = [object[]]@($others.Values)
    if ($otherList.Count -gt 1) {
        # The key is below 10^28 (ticks times 10^9 plus the place), so 28 digits hold its complement to 10^28 - 1.
        $top = [decimal]'9999999999999999999999999999'
        $keys = [string[]]@(foreach ($sighting in $otherList) { ($top - $sighting.Key).ToString('0000000000000000000000000000', [Globalization.CultureInfo]::InvariantCulture) + '|' + $sighting.Name })
        [Array]::Sort([Array]$keys, [Array]$otherList, [System.Collections.IComparer][System.StringComparer]::Ordinal)
    }
    [pscustomobject]@{
        Name       = $(if ($null -ne $chosen) { Format-ITFoundValue $chosen.Name 300 } else { $null })
        Source     = $(if ($null -ne $chosen) { ConvertTo-ITAppNameSource -Sighting $chosen } else { $null })
        Reason     = $reason
        OtherNames = @(foreach ($sighting in $otherList) {
                [pscustomobject]@{ Name = (Format-ITFoundValue $sighting.Name 300); Source = $sighting.Source; SourceFile = $sighting.SourceFile; Record = $sighting.Record; TimeUtc = $sighting.TimeUtc; TimeBasis = $sighting.TimeBasis }
            })
    }
}

function ConvertTo-ITAppNameSource {
    <#
    .SYNOPSIS
        Where an app name was read, as the result holds it: the log, the file, the record and its time.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Sighting)
    [pscustomobject]@{
        PSTypeName = 'IntuneTroubleshooter.AppNameSource'
        Source     = $Sighting.Source
        SourceFile = $Sighting.SourceFile
        Record     = $Sighting.Record
        TimeUtc    = $Sighting.TimeUtc
        TimeBasis  = $Sighting.TimeBasis
    }
}

function Set-ITAppName {
    <#
    .SYNOPSIS
        Gives each Win32, Store and line-of-business app instance its name, the name's source, the other names its ID
        had, or the reason it has none; a named Win32 or Store app's label (its subject in findings, issue maps and the
        timeline) becomes 'Name (app ID)'. Returns the coverage of the names (Coverage.AppNames), or nothing without an
        index.
    .DESCRIPTION
        Line-of-business apps are named by their product code only: the MDM channel carries no display name, and none
        is in the registry dump or MDMDiagReport.xml of packages A, B and C (EnterpriseDesktopAppManagement holds the
        product code, version and download URL). Without -Index (the names could not be read), every Win32 and Store
        app gets -Failure as its reason.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Changes in-memory objects only.')]
    [CmdletBinding()]
    param([AllowEmptyCollection()][object[]] $Instances, $Index, [string] $Failure)
    $named = 0
    foreach ($instance in $Instances) {
        if ($null -eq $instance) { continue }
        $instance.Extra['OtherNames'] = @()
        if ($instance.Flow.Id -eq 'lobApp') {
            $instance.Extra['NameReason'] = 'Line-of-business (MSI) apps have no name on the device: the MDM channel names them by product code only.'
            continue
        }
        if ($null -eq $Index) { $instance.Extra['NameReason'] = $Failure; continue }
        $resolved = Resolve-ITAppName -AppId $instance.Key -Index $Index
        $instance.Extra['Name'] = $resolved.Name
        $instance.Extra['NameSource'] = $resolved.Source
        $instance.Extra['NameReason'] = $resolved.Reason
        $instance.Extra['OtherNames'] = $resolved.OtherNames
        if ($resolved.Name) {
            $instance.Label = '{0} ({1})' -f $resolved.Name, $instance.Key
            $named++
        }
    }
    if ($null -eq $Index) { return }
    [pscustomobject]@{
        PSTypeName = 'IntuneTroubleshooter.AppNameCoverage'
        Sources    = $Index.Sources
        Records    = $Index.Records
        Read       = $Index.Read
        Unreadable = $Index.Unreadable.Count
        AppsListed = $Index.AppsListed
        AppsNamed  = $named
        LatestUtc  = $Index.LatestUtc
    }
}
