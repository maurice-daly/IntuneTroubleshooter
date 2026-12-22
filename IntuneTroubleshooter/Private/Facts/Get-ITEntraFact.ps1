function Get-ITEntraFact {
    <#
    .SYNOPSIS
        Sign-in, token and device registration errors with Microsoft Entra ID, from the two event logs Microsoft documents
        for them.
    .DESCRIPTION
        Reads Microsoft-Windows-AAD/Operational and Microsoft-Windows-User Device Registration/Admin, from the package and
        from a collector ZIP in it, and groups their errors and warnings by event and code (ConvertTo-ITEntraItem). What an
        event or a code means is data: Data/Facts/Entra.json.

        A healthy device logs well over a hundred errors here, so the level of an event says little. Each group gets a Kind:
        - Problem: Microsoft documents a cause somebody has to deal with, or the event says a join failed. It makes a finding.
        - Expected: part of normal use as Microsoft describes it, such as a prompt for multifactor authentication.
        - Routine: healthy devices log it (Observed).
        - Other: documented, but not a problem by itself (Documented is true), or not documented (false). No finding.

        Findings: one for each problem and code. A run of token errors that was short and ended well before the end of the
        evidence (settle in the data file), and a failed join of a device that is joined, are Informational: they are over.
        Get-ITFactFindingState gives the state.
    .PARAMETER Autopilot
        The Autopilot facts (Facts.Autopilot), for how dsregcmd /status says the device is joined; nothing when they could not
        be made.
    .OUTPUTS
        IntuneTroubleshooter.EntraFacts: Evidence (Read, Partial or NoEvidence), Reason, Logs, Counts, Items, ItemsOmitted,
        Joined, EndUtc, References, Findings, Problems.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Session, [AllowNull()] $Autopilot)
    $problems = New-Object 'System.Collections.Generic.List[object]'
    $result = [ordered]@{
        PSTypeName = 'IntuneTroubleshooter.EntraFacts'
        Evidence = 'NoEvidence'; Reason = $null; Logs = [object[]]@(); Counts = $null; Items = [object[]]@(); ItemsOmitted = 0
        Joined = $null; EndUtc = $null; References = $null; Findings = [object[]]@(); Problems = [object[]]@()
    }
    $catalog = $null
    try { $catalog = Get-ITFactCatalog -Name Entra }
    catch {
        Add-ITFactProblem -List $problems -Area 'Entra' -Source 'Data/Facts/Entra.json' -Message (Get-ITErrorText $_)
        $result.Reason = 'The Microsoft Entra ID data file could not be read.'
        $result.Problems = $problems.ToArray()
        return [pscustomobject]$result
    }
    $result.References = Get-ITPropertyValue $catalog 'references'

    $events = @{}
    $read = 0
    $logs = foreach ($log in $catalog.logs) {
        $entry = [ordered]@{ Id = [string]$log.id; Label = [string]$log.label; Channel = [string]$log.channel; Present = $false; Read = $false; Records = 0; Errors = 0; FirstUtc = $null; LastUtc = $null }
        $events[$entry.Id] = [object[]]@()
        try {
            $found = Get-ITSourceData -Session $Session -Name $log.source
            $status = @(Get-ITSourceStatus -Session $Session -Name $log.source)[0]
            $entry.Present = [bool]($null -ne $status -and $status.Present)
            if ($null -ne $status) {
                foreach ($text in $status.Errors) { Add-ITFactProblem -List $problems -Area 'Entra' -Source $entry.Channel -Message $text }
                foreach ($text in $status.Warnings) { Add-ITFactProblem -List $problems -Area 'Entra' -Source $entry.Channel -Message $text -Kind Unrecognised }
            }
            if ($entry.Present) {
                # A file that could not be read gives no records and an error above.
                $entry.Read = [bool]($found.Count -gt 0 -or @($status.Errors).Count -eq 0)
                $events[$entry.Id] = $found
                $entry.Records = $found.Count
                foreach ($item in $found) {
                    if ($item.Severity -in 'Critical', 'Error', 'Warning') { $entry.Errors++ }
                    $time = $item.TimestampUtc
                    if ($time -isnot [datetime]) { continue }
                    if ($null -eq $entry.FirstUtc -or $time -lt $entry.FirstUtc) { $entry.FirstUtc = $time }
                    if ($null -eq $entry.LastUtc -or $time -gt $entry.LastUtc) { $entry.LastUtc = $time }
                }
            }
        }
        catch { Add-ITFactProblem -List $problems -Area 'Entra' -Source $entry.Channel -Message (Get-ITErrorText $_) }
        if ($entry.Read) { $read++ }
        [pscustomobject]$entry
    }
    $result.Logs = [object[]]@($logs)
    $result.Evidence = $(if ($read -eq 0) { 'NoEvidence' } elseif ($read -lt $result.Logs.Count) { 'Partial' } else { 'Read' })
    $missing = @(foreach ($log in $result.Logs) { if (-not $log.Read) { "$($log.Channel) $(if ($log.Present) { 'could not be read' } else { 'is not in the package' })" } })
    if ($missing.Count) { $result.Reason = ($missing -join '; ') + '.' }

    # The end of the evidence: when the package was collected, else the last record of these logs.
    $end = $null
    if ($Session.PSObject.Properties['CollectedAtUtc'] -and $Session.CollectedAtUtc -is [datetime]) { $end = $Session.CollectedAtUtc }
    else { foreach ($log in $result.Logs) { if ($log.LastUtc -is [datetime] -and ($null -eq $end -or $log.LastUtc -gt $end)) { $end = $log.LastUtc } } }
    $result.EndUtc = $end

    try {
        $result.Joined = Get-ITEntraJoined -Autopilot $Autopilot -Events $events -Catalog $catalog
        $items = @(ConvertTo-ITEntraItem -Events $events -Catalog $catalog -Joined $result.Joined -EndUtc $end)
        $counts = [ordered]@{ Problem = 0; Expected = 0; Routine = 0; Other = 0 }
        foreach ($item in $items) { $counts[$item.Kind] += $item.Count }
        $result.Counts = [pscustomobject]$counts
        $result.Findings = [object[]]@(ConvertTo-ITEntraFinding -Items $items -Events $events -Catalog $catalog -Joined $result.Joined)
        $result.Items = [object[]]@($items | Select-Object -First 60)
        $result.ItemsOmitted = [Math]::Max(0, $items.Count - 60)
    }
    catch { Add-ITFactProblem -List $problems -Area 'Entra' -Source 'the Microsoft Entra ID event logs' -Message "The errors could not be grouped: $(Get-ITErrorText $_)" }
    $result.Problems = $problems.ToArray()
    [pscustomobject]$result
}

function Get-ITEntraJoined {
    <#
    .SYNOPSIS
        Whether the device is joined: dsregcmd /status at collection (from the Autopilot facts), and the last event that says
        a join succeeded. Entra and Domain are true, false or nothing when not known.
    #>
    [CmdletBinding()]
    param([AllowNull()] $Autopilot, [Parameter(Mandatory)][hashtable] $Events, [Parameter(Mandatory)] $Catalog)
    $known = @{}
    foreach ($name in 'AzureAdJoined', 'DomainJoined') {
        $fact = Get-ITPropertyValue (Get-ITPropertyValue $Autopilot 'Joined') $name
        $known[$name] = $(if ($null -ne $fact -and [string](Get-ITPropertyValue $fact 'Status') -eq 'Found' -and $fact.Value -is [bool]) { $fact.Value })
    }
    $last = $null
    $rule = $Catalog.joined
    foreach ($item in $Events[[string]$rule.log]) {
        if ($item.Data['EventID'] -in $rule.ids -and $item.TimestampUtc -is [datetime] -and ($null -eq $last -or $item.TimestampUtc -gt $last)) { $last = $item.TimestampUtc }
    }
    [pscustomobject]@{ PSTypeName = 'IntuneTroubleshooter.EntraJoined'; Entra = $known['AzureAdJoined']; Domain = $known['DomainJoined']; LastJoinUtc = $last }
}

function Get-ITEntraCode {
    <#
    .SYNOPSIS
        The code that says most in an event: a Microsoft Entra error (AADSTS and its number) anywhere in it, else the first
        code in its number fields, as 0x and eight digits, or as written when it is small. Nothing when it has none.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] $Fields, [switch] $Http)
    if ($Fields -isnot [System.Collections.IDictionary]) { return }
    foreach ($value in $Fields.Values) { if ($value -is [string] -and $value -cmatch 'AADSTS(\d{4,8})\b') { return "AADSTS$($Matches[1])" } }
    foreach ($name in 'ExitCode', 'ErrorCode', 'Error', 'Status', 'Result', 'value') {
        if (-not $Fields.Contains($name)) { continue }
        $text = "$($Fields[$name])".Trim()
        $number = [long]0
        if ($text -match '0x([0-9A-Fa-f]{8})\b') { $number = [Convert]::ToInt64($Matches[1], 16) }
        elseif (-not [long]::TryParse($text, [Globalization.NumberStyles]::Integer, [Globalization.CultureInfo]::InvariantCulture, [ref] $number)) { continue }
        if ($number -eq 0 -or $number -lt -2147483648L -or $number -gt 4294967295L) { continue }
        if ($number -lt 0) { $number = $number -band 0xFFFFFFFFL }
        if ($number -gt 0xFFFF) { return '0x{0:x8}' -f $number }
        return $(if ($Http) { "HTTP $number" } else { "$number" })
    }
}

function Get-ITEntraText {
    <#
    .SYNOPSIS
        What an event says, for people: the server's description without its trace IDs, the conditions Windows Hello lacks,
        or the fields the data file names. For an event the data file does not know: its fields, without those that name a
        person or a key.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] $Fields, [AllowNull()] $Definition, [Parameter(Mandatory)] $Catalog)
    if ($Fields -isnot [System.Collections.IDictionary]) { return }
    if ($null -ne $Definition -and (Get-ITPropertyValue $Definition 'prerequisites')) {
        $lacking = @(foreach ($rule in $Catalog.prerequisites) { if ($Fields.Contains($rule.field) -and "$($Fields[$rule.field])" -and "$($Fields[$rule.field])" -ne $rule.met) { "$($rule.text): $($Fields[$rule.field])" } })
        if ($lacking.Count) { return Format-ITFoundValue ('Not met: ' + ($lacking -join '; ')) 240 }
        return
    }
    foreach ($name in 'AdditionalInformation', 'ErrorDescription', 'ServerErrorMessage', 'ErrorMessage') {
        if (-not $Fields.Contains($name)) { continue }
        $text = "$($Fields[$name])"
        if ($name -eq 'AdditionalInformation') { if ($text -match '(?s)Description:\s*(.+)$') { $text = $Matches[1] } else { continue } }
        $text = ($text -split '\s*(?:Trace ID:|Logged at |Correlation ID:)')[0].Trim()
        # The server's own message starts at its error number.
        $text = $text -replace '^(?:SubError: \S+\s+)?(?:V2Error: \S+\s+)?(?=AADSTS\d)', ''
        if ($text) { return Format-ITFoundValue $text 240 }
    }
    $names = $(if ($null -ne $Definition) { @(Get-ITPropertyList $Definition 'show') } else { @(foreach ($name in $Fields.Keys) { if ($name -notmatch '(?i)user|upn|mail|sid|token|key|response|debug') { $name } }) })
    $parts = @(foreach ($name in $names) { if ($Fields.Contains($name) -and "$($Fields[$name])") { "${name}: $($Fields[$name])" } })
    if ($parts.Count) { return Format-ITFoundValue ($parts -join '; ') 240 }
}

function ConvertTo-ITEntraItem {
    <#
    .SYNOPSIS
        The errors and warnings of the two logs, grouped by log, event and code, each group with what it means and its Kind.
        Problems first, then what is not judged, then expected, then routine; in each, the most frequent first.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable] $Events, [Parameter(Mandatory)] $Catalog, [AllowNull()] $Joined, [AllowNull()] $EndUtc)
    $definitions = @{}
    foreach ($entry in $Catalog.events) { $definitions["$($entry.log)|$($entry.id)"] = $entry }
    $codes = @{}
    foreach ($entry in $Catalog.codes) { if (-not $codes.ContainsKey([string]$entry.code)) { $codes[[string]$entry.code] = New-Object 'System.Collections.Generic.List[object]' }; $codes[[string]$entry.code].Add($entry) }

    $groups = [ordered]@{}
    foreach ($log in $Catalog.logs) {
        foreach ($record in $Events[[string]$log.id]) {
            if ($record.Severity -notin 'Critical', 'Error', 'Warning') { continue }
            $id = $record.Data['EventID']
            $definition = $definitions["$($log.id)|$id"]
            $fields = $(if ($record.Data.Contains('Fields')) { $record.Data['Fields'] })
            $code = Get-ITEntraCode -Fields $fields -Http:([bool](Get-ITPropertyValue $definition 'http'))
            # What the code means: an entry for this event wins over one for any event.
            $meaning = $null
            if ($code -and $codes.ContainsKey($code)) {
                foreach ($entry in $codes[$code]) {
                    $only = @(Get-ITPropertyList $entry 'events')
                    if ($only.Count -and $id -notin $only) { continue }
                    $where = Get-ITPropertyValue $entry 'where'
                    if ($null -ne $where -and "$($fields[[string]$where.field])" -notmatch $where.match) { continue }
                    if ($null -eq $meaning -or $only.Count) { $meaning = $entry }
                }
            }
            $key = "$($log.id)|$id|$code|$(if ($null -ne $meaning -and $null -ne (Get-ITPropertyValue $meaning 'where')) { 'known' })".TrimEnd('|')
            $group = $groups[$key]
            if ($null -eq $group) {
                $group = @{ Id = $key; Log = $log; EventId = $id; Code = $code; Definition = $definition; Meaning = $meaning; Records = (New-Object 'System.Collections.Generic.List[object]'); Resources = (New-Object 'System.Collections.Generic.List[string]') }
                $groups[$key] = $group
            }
            $group.Records.Add($record)
            if ($null -ne $fields -and $fields.Contains('AdditionalInformation') -and "$($fields['AdditionalInformation'])" -match 'resource: ([^\s,]+)' -and -not $group.Resources.Contains($Matches[1])) { $group.Resources.Add($Matches[1]) }
        }
    }

    $made = @(foreach ($group in $groups.Values) {
            $definition = $group.Definition
            $meaning = $group.Meaning
            $about = $meaning
            $kind = $(if ($null -ne $meaning) { [string]$meaning.kind } else { 'Other' })
            $finding = $(if ($null -ne $meaning) { [string](Get-ITPropertyValue $meaning 'finding') })
            $eventFinding = [string](Get-ITPropertyValue $definition 'finding')
            $level = @($group.Records | Where-Object { $_.Severity -ne 'Warning' }).Count
            if ($eventFinding -and $level) { $kind = 'Problem'; $finding = $eventFinding }
            elseif ($null -eq $meaning -and (Get-ITPropertyValue $definition 'kind')) { $kind = [string]$definition.kind; $about = $definition }
            foreach ($exception in $Catalog.exceptions) {
                if ($exception.log -ne $group.Log.id -or $group.EventId -notin $exception.ids -or $exception.code -ne $group.Code) { continue }
                if ($exception.unless -eq 'domainJoined' -and (Get-ITPropertyValue $Joined 'Domain') -eq $true) { continue }
                $kind = [string]$exception.kind
                $about = $exception
                $finding = $null
            }
            $times = [datetime[]]@(foreach ($record in $group.Records) { if ($record.TimestampUtc -is [datetime]) { $record.TimestampUtc } })
            $repeat = Measure-ITRepeat -Times $times -EndUtc $EndUtc
            $newest = $group.Records[$group.Records.Count - 1]
            foreach ($record in $group.Records) { if ($record.TimestampUtc -is [datetime] -and ($newest.TimestampUtc -isnot [datetime] -or $record.TimestampUtc -gt $newest.TimestampUtc)) { $newest = $record } }
            $settle = $Catalog.settle
            $short = $null -ne $repeat.SinceMinutes -and $repeat.SpanMinutes -le $settle.spanMinutes -and $repeat.SinceMinutes -ge $settle.quietMinutes
            $mark = [string](Get-ITPropertyValue $about 'mark')
            [pscustomobject]@{
                PSTypeName   = 'IntuneTroubleshooter.EntraItem'
                Id           = $group.Id
                Log          = [string]$group.Log.id
                EventId      = $group.EventId
                Title        = $(if ($null -ne $definition) { [string]$definition.title })
                Code         = $group.Code
                Name         = $(if ($null -ne $meaning) { Get-ITPropertyValue $meaning 'name' })
                Meaning      = $(if ($null -ne $about) { [string](Get-ITPropertyValue $about 'meaning') })
                Action       = $(if ($null -ne $meaning -and $kind -ne 'Expected') { Get-ITPropertyValue $meaning 'action' })
                Kind         = $kind
                Finding      = $(if ($kind -eq 'Problem' -and $finding) { $finding })
                Documented   = $mark -eq 'Documented'
                Mark         = $(if ($mark) { $mark })
                Reference    = $(if ($null -ne $about) { Get-ITPropertyValue $about 'reference' })
                Count        = $group.Records.Count
                FirstUtc     = $repeat.FirstUtc
                LastUtc      = $repeat.LastUtc
                Attempts     = $repeat.Attempts
                EveryMinutes = $repeat.EveryMinutes
                Ongoing      = $repeat.Ongoing
                Settled      = [bool]$short
                Resources    = [string[]]@($group.Resources | Select-Object -First 8)
                ResourceCount = $group.Resources.Count
                Message      = Get-ITEntraText -Fields $(if ($newest.Data.Contains('Fields')) { $newest.Data['Fields'] }) -Definition $definition -Catalog $Catalog
            }
        })
    if ($made.Count -gt 1) {
        $order = @{ Problem = 0; Other = 1; Expected = 2; Routine = 3 }
        $keys = [string[]]@($made | ForEach-Object { '{0}|{1:d9}|{2}' -f $order[$_.Kind], (999999999 - $_.Count), $_.Id })
        [Array]::Sort([Array]$keys, [Array]$made, [System.Collections.IComparer][System.StringComparer]::Ordinal)
    }
    $made
}

function ConvertTo-ITEntraFinding {
    <#
    .SYNOPSIS
        One fact finding for each problem and code. InstanceKey is '<problem>|<code>', by which Get-ITFactFindingState finds
        the items again.
    #>
    [CmdletBinding()]
    param([AllowEmptyCollection()][object[]] $Items = @(), [Parameter(Mandatory)][hashtable] $Events, [Parameter(Mandatory)] $Catalog, [AllowNull()] $Joined)
    $groups = [ordered]@{}
    foreach ($item in $Items) {
        if (-not $item.Finding) { continue }
        $key = Get-ITEntraFindingKey -Item $item
        if (-not $groups.Contains($key)) { $groups[$key] = New-Object 'System.Collections.Generic.List[object]' }
        $groups[$key].Add($item)
    }
    foreach ($key in $groups.Keys) {
        $set = $groups[$key]
        $main = $set[0]
        $definition = Get-ITPropertyValue $Catalog.findings $main.Finding
        $known = $null
        foreach ($entry in $Catalog.codes) { if ($entry.code -eq $main.Code) { $known = $entry; break } }
        $count = 0
        $first = $null
        $last = $null
        foreach ($item in $set) {
            $count += $item.Count
            if ($item.FirstUtc -is [datetime] -and ($null -eq $first -or $item.FirstUtc -lt $first)) { $first = $item.FirstUtc }
            if ($item.LastUtc -is [datetime] -and ($null -eq $last -or $item.LastUtc -gt $last)) { $last = $item.LastUtc }
        }
        $over = $(if ($main.Finding -eq 'join') { (Get-ITEntraJoinState -Joined $Joined -LastUtc $last) -eq 'Joined' } else { @($set | Where-Object { -not $_.Settled }).Count -eq 0 })
        $short = [string](Get-ITPropertyValue $known 'short')
        if (-not $short) { $short = $(if ($main.Title) { $main.Title.Substring(0, 1).ToLowerInvariant() + $main.Title.Substring(1) } else { "event $($main.EventId)" }) }
        $stamp = { param($Time) $Time.ToString('yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture) + ' UTC' }
        $when = $(if ($null -eq $first) { '' } elseif ($first -eq $last) { " at $(& $stamp $first)" } else { " between $(& $stamp $first) and $(& $stamp $last)" })
        $log = @($Catalog.logs | Where-Object { $_.id -eq $main.Log })[0]
        $for = $(if ($main.ResourceCount) { " The apps asked for access to $(($main.Resources | Select-Object -First 3) -join ', ')$(if ($main.ResourceCount -gt 3) { " and $($main.ResourceCount - 3) more" })." })
        # The last three records of the group, from the logs.
        $records = @(foreach ($item in $set) {
                foreach ($record in $Events[$item.Log]) {
                    if ($record.Data['EventID'] -ne $item.EventId -or $record.Severity -notin 'Critical', 'Error', 'Warning') { continue }
                    if ((Get-ITEntraCode -Fields $(if ($record.Data.Contains('Fields')) { $record.Data['Fields'] })) -eq $item.Code) { $record }
                }
            })
        $references = @(foreach ($name in @($main.Reference) + @(Get-ITPropertyList $definition 'references')) {
                $reference = $(if ($name) { Get-ITPropertyValue $Catalog.references $name })
                if ($null -ne $reference) { [pscustomobject]@{ title = [string]$reference.title; url = [string]$reference.url } }
            })
        $finding = [pscustomobject]@{
            PSTypeName      = 'IntuneTroubleshooter.FactFinding'
            Id              = "Entra.$($definition.id).$(if ($main.Code) { $main.Code -replace '[^\w]', '' } else { "Event$($main.EventId)" })"
            Category        = 'Entra'
            Title           = "$($definition.title): $short$(if ($main.Code) { " ($($main.Code))" })"
            Severity        = $(if ($over) { 'Informational' } else { [string]$definition.severity })
            Confidence      = [string]$definition.confidence
            Summary         = "$($log.channel) has $count $(if ($count -eq 1) { 'error' } else { 'errors' }) of this kind$when.$for $($definition.impact)"
            Cause           = $(if ($main.Meaning) { "$(if ($main.Name) { "$($main.Name): " })$($main.Meaning)" })
            Mark            = $main.Mark
            Recommendations = [string[]]@(if ($main.Action) { $main.Action })
            References      = $references
            Evidence        = @($records | Select-Object -Last 3 | ForEach-Object { New-ITEvidence -InputObject $_ -MaxExcerpt 400 })
            Setting         = $null
            InstanceKey     = $key
            Subject         = $short.Substring(0, 1).ToUpperInvariant() + $short.Substring(1)
            Problem         = New-ITFindingProblem ([string]$definition.title)
            ErrorCode       = New-ITFindingCode -Code $main.Code -Name $main.Name -Meaning $main.Meaning -Short $(if (Get-ITPropertyValue $known 'short') { $short.Substring(0, 1).ToUpperInvariant() + $short.Substring(1) })
        }
        $finding
    }
}

function Get-ITEntraFindingKey {
    <#
    .SYNOPSIS
        '<problem>|<code>' of an item, or '<problem>|event <number>' when it has no code.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] $Item)
    "$($Item.Finding)|$(if ($Item.Code) { $Item.Code } else { "event $($Item.EventId)" })"
}

function Get-ITEntraJoinState {
    <#
    .SYNOPSIS
        Whether a device whose join failed is joined since: Joined, NotJoined or CannotTell.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] $Joined, [AllowNull()] $LastUtc)
    $state = Get-ITPropertyValue $Joined 'Entra'
    if ($state -eq $true) { return 'Joined' }
    if ($state -eq $false) { return 'NotJoined' }
    $success = Get-ITPropertyValue $Joined 'LastJoinUtc'
    if ($success -is [datetime] -and $LastUtc -is [datetime] -and $success -gt $LastUtc) { return 'Joined' }
    'CannotTell'
}
