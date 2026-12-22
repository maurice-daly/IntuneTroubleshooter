function Get-ITStateHistoryFact {
    <#
    .SYNOPSIS
        How the state of each app, platform script and setup phase changed while the Autopilot collector ran, from the
        collector's registry snapshots (Supplement:RegistrySnapshots).
    .DESCRIPTION
        The registry export in a package from Intune holds only the states at the time it was made. The collector looks at
        the same keys about once a minute and writes a snapshot each time something changed, so an app that failed and was
        then installed, or a state that was cleared before Intune collected the package, is seen only here.

        Data/Facts/StateHistory.json says which keys hold a state and what each state means. The snapshots are read in
        the order the session gives (collections earliest first, then the order they were taken), not by their times: a
        time sync can set the clock back during setup. An item is one key; it gets a state when it is first seen and
        another each time its state or its error code differs from the one before. The time of a state is when the
        collector first saw it, so the change came shortly before.

        Items lists what a person would look at: every item that changed, that failed, that is not finished, or that has
        a state this module does not recognise. The others (seen once, in one finished state) are counted in Unchanged.
        A key that is missing from a later snapshot is never taken as removed or as fixed: a snapshot can be cut short,
        and a key can be unreadable. The item keeps its last state, and InLastSnapshot is false.

        This is a history. It changes no flow's outcome; the state at the end is in the package's own registry export,
        which the flows read. A failure that is over and that nothing else in the result shows becomes an Informational
        finding once the flows are known (Get-ITStateHistoryFinding).

        Notes says what the history cannot show: snapshots the collector dropped to keep its ZIP small, snapshots at the
        collector's limit of values, and items or states left out here. Keys the collector could not read are Problems,
        one for each message with the number of snapshots, not one for each snapshot.
    .OUTPUTS
        IntuneTroubleshooter.StateHistoryFacts: Evidence (Read or NoEvidence), Reason, Snapshots, FirstUtc, LastUtc,
        Collections, Items, ItemsOmitted, Unchanged, Notes, Problems.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseLiteralInitializerForHashtable', '', Justification = 'Keys are compared with an explicit comparer.')]
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Session)
    $problems = New-Object 'System.Collections.Generic.List[object]'
    $notes = New-Object 'System.Collections.Generic.List[string]'
    $result = [ordered]@{
        PSTypeName = 'IntuneTroubleshooter.StateHistoryFacts'
        Evidence = 'NoEvidence'; Reason = $null; Snapshots = 0; FirstUtc = $null; LastUtc = $null
        Collections = @(); Items = @(); ItemsOmitted = 0; Unchanged = @(); Notes = [string[]]@(); Problems = @()
    }
    $catalog = $null
    try { $catalog = Get-ITFactCatalog -Name StateHistory }
    catch {
        Add-ITFactProblem -List $problems -Area 'StateHistory' -Source 'Data/Facts/StateHistory.json' -Message (Get-ITErrorText $_)
        $result.Reason = 'The state history data file could not be read.'
        $result.Problems = $problems.ToArray()
        return [pscustomobject]$result
    }
    $kinds = @(Get-ITStateHistoryKind -Catalog $catalog -Problems $problems)
    $sourceName = [string]$catalog.source

    $supplements = @()
    try { $supplements = @(Get-ITSessionSupplement -Session $Session) }
    catch { Add-ITFactProblem -List $problems -Area 'StateHistory' -Source 'Supplement:Collector' -Message (Get-ITErrorText $_) }
    $history = $null
    try { $history = Read-ITSnapshotState -Session $Session -SourceName $sourceName -Kinds $kinds -Limit ([int]$catalog.collectorLimit) -Problems $problems }
    catch { Add-ITFactProblem -List $problems -Area 'StateHistory' -Source $sourceName -Message (Get-ITErrorText $_) }
    $snapshots = @(if ($null -ne $history) { $history.Snapshots })

    if ($snapshots.Count -eq 0) {
        $result.Reason = $(if ($supplements.Count -eq 0) { 'The package has no Autopilot collector ZIP, so only the states at the time of collection are known.' }
            else { "The collector ZIP has no registry snapshot that could be read ($(@($supplements | ForEach-Object { $_.DisplayPath }) -join ', ')), so only the states at the time of collection are known." })
        $result.Problems = $problems.ToArray()
        return [pscustomobject]$result
    }

    $done = 'Completed', 'Installed', 'Succeeded', 'NotRequired'
    $listed = New-Object 'System.Collections.Generic.List[object]'
    $unchanged = [ordered]@{}
    foreach ($item in $history.Items) {
        $states = $item.States.ToArray()
        $final = $states[$states.Count - 1]
        if ($states.Count -eq 1 -and $done -contains $final.Outcome) {
            $unchanged[$item.Kind.Id] = 1 + [int]$unchanged[$item.Kind.Id]
            continue
        }
        $listed.Add((ConvertTo-ITStateHistoryItem -Item $item -MaxStates ([int]$catalog.maxStates)))
    }
    # What needs a look first: failed at the end, then not finished or not recognised, then recovered, then the rest.
    # Each group in the order the items were first seen, so the list does not depend on the edition's sort.
    $ordered = @(foreach ($rank in 0..3) { foreach ($item in $listed) { if ($item.Rank -eq $rank) { $item } } })
    $max = [int]$catalog.maxItems
    if ($ordered.Count -gt $max) {
        $result.ItemsOmitted = $ordered.Count - $max
        $notes.Add("$($ordered.Count) items changed or did not finish; the first $max are listed, failures first.")
        $ordered = @($ordered[0..($max - 1)])
    }
    $omittedStates = 0
    foreach ($item in $ordered) { $omittedStates += $item.StatesOmitted; $item.PSObject.Properties.Remove('Rank') }
    if ($omittedStates) { $notes.Add("$omittedStates state change(s) are left out: an item lists at most $([int]$catalog.maxStates), its first and its latest.") }

    $collections = @(foreach ($supplement in $supplements) {
            $prefix = "$($supplement.DisplayPath)/registry/"
            $own = @(foreach ($snapshot in $snapshots) { if (([string]$snapshot.Path).StartsWith($prefix, [System.StringComparison]::OrdinalIgnoreCase)) { $snapshot } })
            $dropped = @($supplement.Manifest.Dropped | Where-Object { $null -ne $_ -and $_.Path -like 'registry/*' })
            if ($dropped.Count) { $notes.Add("The collector dropped $($dropped.Count) registry snapshot(s) of $($supplement.DisplayPath) to keep its ZIP under its size limit, so changes between the first and the last snapshot can be missing.") }
            [pscustomobject]@{
                Path      = $supplement.DisplayPath
                Mode      = $supplement.Manifest.Mode
                Snapshots = $own.Count
                Dropped   = $dropped.Count
                FirstUtc  = $(if ($own.Count) { $own[0].CapturedUtc })
                LastUtc   = $(if ($own.Count) { $own[$own.Count - 1].CapturedUtc })
            }
        })
    if ($history.AtLimit) { $notes.Add("$($history.AtLimit) snapshot(s) hold $([int]$catalog.collectorLimit) or more keys and values, the collector's own limit, so they may be cut short.") }

    $result.Evidence = 'Read'
    $result.Snapshots = $snapshots.Count
    $result.FirstUtc = $snapshots[0].CapturedUtc
    $result.LastUtc = $snapshots[$snapshots.Count - 1].CapturedUtc
    $result.Collections = $collections
    $result.Items = $ordered
    $result.Unchanged = @(foreach ($kind in $kinds) { if ($unchanged[$kind.Id]) { [pscustomobject]@{ Kind = $kind.Id; Title = $kind.Title; Count = [int]$unchanged[$kind.Id] } } })
    $result.Notes = [string[]]$notes.ToArray()
    $result.Problems = $problems.ToArray()
    [pscustomobject]$result
}

function Get-ITStateHistoryKind {
    <#
    .SYNOPSIS
        The kinds of item in StateHistory.json, checked and ready to match. One that cannot be used is a problem and is
        left out; the others are still read.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Catalog, [Parameter(Mandatory)][AllowEmptyCollection()] $Problems)
    foreach ($definition in $Catalog.kinds) {
        $id = [string](Get-ITPropertyValue $definition 'id')
        try {
            $read = [string](Get-ITPropertyValue $definition 'read')
            if ('flag', 'number', 'text', 'enforcement' -cnotcontains $read) { throw "read '$(Format-ITFoundValue $read)' is not known" }
            $states = Get-ITPropertyValue $definition 'states'
            # The states of a Win32 app are shared with the flows, so they are read from the same place.
            if ($states -is [string]) {
                if ($states -cne 'enforcementStates') { throw "states '$(Format-ITFoundValue $states)' is not known" }
                $states = (Get-ITAnalysisKnowledge).EnforcementStates
            }
            if ($null -eq $states) { throw 'it has no states' }
            $key = [string]$definition.key
            $null = 'x' -match $key
            if (-not (Get-ITPropertyValue $definition 'contains')) { throw 'it has no contains' }
            [pscustomobject]@{
                Id       = $id
                Title    = [string]$definition.title
                KeyRegex = "(?i)$key"
                Contains = [string]$definition.contains
                Value    = [string]$definition.value
                Code     = [string](Get-ITPropertyValue $definition 'code')
                Read     = $read
                States   = $states
            }
        }
        catch { Add-ITFactProblem -List $Problems -Area 'StateHistory' -Source 'Data/Facts/StateHistory.json' -Message "The kind '$(Format-ITFoundValue $id)' could not be used: $(Get-ITErrorText $_)" }
    }
}

function Read-ITStateHistoryValue {
    <#
    .SYNOPSIS
        One registry value as a state: State (as found), Text, Outcome and Code. A value of another type or form, or a
        state StateHistory.json does not list, gets the outcome Unrecognised and keeps what was found.
    #>
    # A plain function (no CmdletBinding): it runs for every item of every snapshot.
    param($Kind, $Value, $Values)
    $data = $Value.Data
    $type = [string]$Value.Type
    $state = $null
    $code = $null
    switch ($Kind.Read) {
        { $_ -eq 'flag' -or $_ -eq 'number' } {
            if (($type -eq 'DWord' -or $type -eq 'QWord') -and $null -ne $data) {
                $state = [string]$data
                if ($Kind.Read -eq 'flag' -and $state -ne '0') { $state = '1' }
            }
        }
        'text' { if ($type -eq 'String' -and $data) { $state = [string]$data } }
        'enforcement' {
            if ($type -eq 'String' -and $data -match '"EnforcementState"\s*:\s*(\d{1,9})\s*[,}]') {
                $state = $Matches[1]
                if ($data -match '"ErrorCode"\s*:\s*(-?\d{1,20})\s*[,}]') { $code = $Matches[1] }
            }
        }
    }
    if ($null -eq $state) {
        $found = Format-ITFoundValue "$type '$(Format-ITRegistryValueText -Value $Value)'"
        return [pscustomobject]@{ State = $found; Text = $null; Outcome = 'Unrecognised'; Code = $null }
    }
    if ($Kind.Code) {
        $other = $null
        if ($Values.TryGetValue($Kind.Code, [ref] $other) -and $null -ne $other.Data -and [string]$other.Data -match '^-?\d{1,20}$') { $code = [string]$other.Data }
    }
    if ($code -eq '0') { $code = $null }
    $known = Get-ITPropertyValue $Kind.States $state
    if ($null -eq $known) { return [pscustomobject]@{ State = $state; Text = $null; Outcome = 'Unrecognised'; Code = $code } }
    $text = Get-ITPropertyValue $known 'text'
    # The meanings end with a note on where they were seen, which is for this project and not for a reader.
    if (-not $text) { $text = [string](Get-ITPropertyValue $known 'meaning') -replace '\s*\((?:seen|kept) [^()]*\)$', '' }
    [pscustomobject]@{ State = $state; Text = [string]$text; Outcome = [string]$known.outcome; Code = $code }
}

function ConvertTo-ITStateHistoryItem {
    <#
    .SYNOPSIS
        An item as it goes into the facts, with Rank for the order of the list (removed once it is sorted).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Item, [Parameter(Mandatory)][int] $MaxStates)
    $states = $Item.States.ToArray()
    $final = $states[$states.Count - 1]
    $failures = @(foreach ($state in $states) { if ($state.Outcome -eq 'Failed') { $state } })
    $good = 'Completed', 'Installed', 'Succeeded', 'NotRequired'
    $recovered = $failures.Count -gt 0 -and $good -contains $final.Outcome
    $rank = 3
    if ($final.Outcome -eq 'Failed') { $rank = 0 } elseif ($good -notcontains $final.Outcome) { $rank = 1 } elseif ($recovered) { $rank = 2 }
    $omitted = 0
    $shown = $states
    if ($states.Count -gt $MaxStates) {
        $head = [int][Math]::Floor($MaxStates / 4)
        $omitted = $states.Count - $MaxStates
        $shown = @($states[0..($head - 1)]) + @($states[($states.Count - ($MaxStates - $head))..($states.Count - 1)])
    }
    $device = $Item.Owner -eq 'Device' -or $Item.Owner -eq '00000000-0000-0000-0000-000000000000'
    [pscustomobject]@{
        PSTypeName     = 'IntuneTroubleshooter.StateHistoryItem'
        Kind           = $Item.Kind.Id
        KindTitle      = $Item.Kind.Title
        Id             = $(if ($Item.Id) { ([string]$Item.Id).ToLowerInvariant() })
        Name           = $(if (-not $Item.Id -and $Item.Name) { [string]$Item.Name })
        Revision       = $(if ($Item.Revision) { [string]$Item.Revision })
        Scope          = $(if ($device) { 'Device' } else { 'User' })
        User           = $(if (-not $device) { $Item.Owner })
        Key            = $Item.Path
        Outcome        = $final.Outcome
        Failures       = $failures.Count
        Recovered      = $recovered
        FirstFailedUtc = $(if ($failures.Count) { $failures[0].Utc })
        States         = @($shown)
        StatesOmitted  = $omitted
        LastSeenUtc    = $Item.LastUtc
        InLastSnapshot = $Item.Present
        Rank           = $rank
    }
}

function Read-ITSnapshotState {
    <#
    .SYNOPSIS
        Reads the collector's registry snapshots one after another and returns the states of the items in them.
    .DESCRIPTION
        A snapshot holds up to 20,000 values and a collection up to 300 snapshots, of which each differs from the one
        before in a few keys. Turning every value of every snapshot into objects (the source Supplement:RegistrySnapshots)
        took minutes and gigabytes, so the files are read here as text: Split-ITSnapshotText takes out the keys that can
        hold a state, and only those that are not in the snapshot before, letter for letter, go through the parser
        (Read-ITRegistrySnapshot). One snapshot is in memory at a time. A file that is not in the form the collector
        writes is read whole by the same parser, so nothing is passed over because of its form.

        Each file is read in its own try/catch: one that cannot be read is a problem with its name, and the others are
        still read. What the parser warns about is a problem, each message once: a key the collector could not read with
        the number of snapshots that say so, anything else (a value that does not fit its type) with the first file.
    .OUTPUTS
        An object with Snapshots (Path and CapturedUtc of each one read, in the order taken), Items and AtLimit (how many
        snapshots reached the collector's limit of keys and values).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] $Session,
        [Parameter(Mandatory)][string] $SourceName,
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]] $Kinds,
        [Parameter(Mandatory)][int] $Limit,
        [Parameter(Mandatory)][AllowEmptyCollection()] $Problems
    )
    $snapshots = New-Object 'System.Collections.Generic.List[object]'
    $items = [ordered]@{}
    $unknown = [ordered]@{}
    $warnings = [ordered]@{}
    $atLimit = 0
    # The path in the file's text, where a backslash is written as two.
    $contains = (@(foreach ($kind in $Kinds) { [regex]::Escape($kind.Contains.Replace('\', '\\')) }) | Select-Object -Unique) -join '|'
    # The keys of the snapshot before, as text. Nothing when they are not known: the next one is then read in full.
    $before = $null
    $lastUtc = $null
    foreach ($file in (Resolve-ITSessionSource -Session $Session -Name $SourceName).Plan) {
        $parsed = $null
        $parts = $null
        $now = $null
        $gone = $null
        try {
            $local = Get-ITSessionFile -Session $Session -File $file
            $text = Read-ITTextFile -Path $local
            $parts = Split-ITSnapshotText -Text $text -Contains $contains
            if ($null -ne $parts) {
                $now = [System.Collections.Generic.HashSet[string]]::new([string[]]$parts.Keys)
                $changed = $parts.Keys
                if ($null -ne $before) {
                    $new = [System.Collections.Generic.HashSet[string]]::new($now)
                    $new.ExceptWith($before)
                    $changed = [string[]]@($new)
                    $before.ExceptWith($now)
                    $gone = @(Get-ITSnapshotKeyPath -Keys ([string[]]@($before)))
                }
                $parsed = Read-ITRegistrySnapshot -Path $local -SourceFile $file.DisplayPath -Text ($parts.Head + '[' + ($changed -join ',') + ']' + $parts.Tail)
                if ($parsed.Error) { $parsed = $null; $parts = $null; $now = $null; $gone = $null }
            }
            if ($null -eq $parts) { $parsed = Read-ITRegistrySnapshot -Path $local -SourceFile $file.DisplayPath -Text $text }
            if ($parsed.Error) { throw $parsed.Error }
        }
        catch {
            Add-ITFactProblem -List $Problems -Area 'StateHistory' -Source $file.DisplayPath -Message "The registry snapshot could not be read: $(Get-ITErrorText $_)"
            $before = $null
            continue
        }
        foreach ($warning in $parsed.Warnings) {
            if ($null -eq $warnings[$warning]) { $warnings[$warning] = [pscustomobject]@{ Count = 0; First = $file.DisplayPath } }
            $warnings[$warning].Count++
        }
        $size = $(if ($null -ne $parts) { $parts.Count } else { $parsed.ValueCount + $parsed.KeyCount })
        # The collector stops at a number of values and keys together, and does not say so in the snapshot.
        if ($size -ge $Limit) { $atLimit++ }

        $seen = @{}
        foreach ($key in $parsed.Keys.Values) {
            $path = $key.Path
            foreach ($kind in $Kinds) {
                if (-not ($path -match $kind.KeyRegex)) { continue }
                $groups = $Matches
                $value = $null
                if (-not $key.Values.TryGetValue($kind.Value, [ref] $value)) { break }
                $state = Read-ITStateHistoryValue -Kind $kind -Value $value -Values $key.Values
                $itemKey = $path.ToUpperInvariant()
                $seen[$itemKey] = $true
                $item = $items[$itemKey]
                if ($null -eq $item) {
                    $item = [pscustomobject]@{ Kind = $kind; Path = $path; Owner = [string]$groups['owner']; Id = $groups['id']; Name = $groups['name']; Revision = $groups['revision']; States = (New-Object 'System.Collections.Generic.List[object]'); LastUtc = $null; Present = $true }
                    $items[$itemKey] = $item
                }
                $item.Present = $true
                $last = $(if ($item.States.Count) { $item.States[$item.States.Count - 1] })
                if ($null -eq $last -or $last.State -cne $state.State -or $last.Code -cne $state.Code) {
                    $item.States.Add([pscustomobject]@{ Utc = $parsed.CapturedUtc; State = $state.State; Text = $state.Text; Outcome = $state.Outcome; Code = $state.Code; Snapshot = $file.DisplayPath })
                    if ($state.Outcome -eq 'Unrecognised') {
                        $id = "$($kind.Id)|$($state.State)"
                        if ($null -eq $unknown[$id]) { $unknown[$id] = [pscustomobject]@{ Kind = $kind; State = $state.State; Path = $path; Items = @{} } }
                        $unknown[$id].Items[$itemKey] = $true
                    }
                }
                break
            }
        }
        # Items this snapshot does not have: last seen in the one before.
        $missing = @(if ($null -ne $gone) { foreach ($path in $gone) { $path.ToUpperInvariant() } } else { $items.Keys })
        foreach ($itemKey in $missing) {
            $item = $items[$itemKey]
            if ($null -eq $item -or $seen[$itemKey] -or -not $item.Present) { continue }
            $item.Present = $false
            $item.LastUtc = $lastUtc
        }
        $before = $now
        $lastUtc = $parsed.CapturedUtc
        $snapshots.Add([pscustomobject]@{ Path = $file.DisplayPath; CapturedUtc = $parsed.CapturedUtc })
    }
    foreach ($item in $items.Values) { if ($item.Present) { $item.LastUtc = $lastUtc } }

    foreach ($text in @($warnings.Keys)) {
        $warning = $warnings[$text]
        # Only a key's failure is in every snapshot it applies to; a value is read again only when its key changed.
        if ($text -clike 'The collector could not read *') { Add-ITFactProblem -List $Problems -Area 'StateHistory' -Source $SourceName -Kind Unrecognised -Message "$text$(if ($warning.Count -gt 1) { " (in $($warning.Count) snapshots)" })" }
        else { Add-ITFactProblem -List $Problems -Area 'StateHistory' -Source $warning.First -Kind Unrecognised -Message $text }
    }
    foreach ($entry in $unknown.Values) {
        Add-ITFactProblem -List $Problems -Area 'StateHistory' -Source $SourceName -Kind Unrecognised -Message "$($entry.Kind.Title): unrecognised $($entry.Kind.Value) '$(Format-ITFoundValue $entry.State)' in $($entry.Items.Count) item(s), first in '$(Format-ITFoundValue $entry.Path 300)'."
    }
    [pscustomobject]@{ Snapshots = $snapshots.ToArray(); Items = @($items.Values); AtLimit = $atLimit }
}

function Split-ITSnapshotText {
    <#
    .SYNOPSIS
        A snapshot's text in parts: Head and Tail (what is before and after the list of keys), Keys (the text of each key
        whose text matches -Contains) and Count (keys and values in the whole snapshot). Nothing when the text is not in
        the form the collector writes, {capturedUtc, keys:[{path, values:[...]}]}: it must then be read whole.
    .DESCRIPTION
        Only operators are used on the text: PowerShell 7.3 and later pass the arguments of each .NET method call to the
        antimalware scan (docs/DEVELOPING.md), and a snapshot can be several MB.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyString()][string] $Text, [Parameter(Mandatory)][AllowEmptyString()][string] $Contains)
    # A backslash written as \u005c would hide a path from -Contains.
    if (-not $Contains -or $Text -match '\\u005c') { return }
    # One key: a path, then a list of values, which can hold text, objects and one more level of lists (a MultiString).
    # A quote inside a text is written \", so this never starts or ends inside one.
    $string = '"(?>[^"\\]+|\\.)*"'
    $key = '\{\s*"path"\s*:\s*' + $string + '\s*,\s*"values"\s*:\s*\[(?>[^"\[\]]+|' + $string + '|\[(?>[^"\[\]]+|' + $string + ')*\])*\]\s*\}'
    $frame = $Text -replace $key, '0'
    if ($frame -notmatch '(?s)^(\s*\{.*?"keys"\s*:\s*)\[\s*0(?:\s*,\s*0)*\s*\](.*)$') { return }
    $head = $Matches[1]
    $tail = $Matches[2]
    $all = @(($Text -split "($key)") -match '^\{\s*"path"')
    [pscustomobject]@{
        Head  = $head
        Tail  = $tail
        Keys  = [string[]]@($all -match $Contains)
        Count = $all.Count + ($Text -split '"name"\s*:').Count - 1
    }
}

function Get-ITSnapshotKeyPath {
    <#
    .SYNOPSIS
        The paths of keys given as text (Split-ITSnapshotText), read as JSON together.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param([AllowEmptyCollection()][string[]] $Keys)
    if ($null -eq $Keys -or $Keys.Count -eq 0) { return }
    $paths = $Keys -replace '(?s)^\{\s*"path"\s*:\s*("(?>[^"\\]+|\\.)*").*$', '$1'
    foreach ($path in (ConvertFrom-ITJson -Text ('{"p":[' + ($paths -join ',') + ']}')).p) { [string]$path }
}
