function Get-ITFlowItem {
    <#
    .SYNOPSIS
        The matches of some patterns, merged in evidence order (corrected time where comparable, then source and record
        order: see Find-ITPatternMatch's SortKey).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Context, [Parameter(Mandatory)][string[]] $PatternId, [string[]] $Source)
    $all = @(
        foreach ($id in $PatternId) {
            foreach ($match in (Get-ITPatternMatchList -Index $Context.Index -PatternId $id)) {
                if ($Source -and $Source -notcontains $match.Source) { continue }
                $match
            }
        }
    )
    if ($all.Count -gt 1) {
        $keys = [decimal[]]@(foreach ($match in $all) { $match.SortKey })
        $all = Get-ITStableOrder -Key $keys -Item $all
    }
    , $all
}

function Get-ITAttemptPatternSet {
    <#
    .SYNOPSIS
        The pattern IDs present in an attempt, as a set.
    .DESCRIPTION
        With -Cache (a hashtable kept by the caller for one keyer run) and -Key (the instance's key), the set of the
        instance's latest attempt is kept and only the records added since the last call are read: attempts only grow
        while records are keyed. Without it the set is made from all the attempt's records.
    .NOTES
        Regression (performance): the Win32 and platform script keyers made the set again from every record of the
        attempt for each record they keyed, which is quadratic in the records of one attempt (an app retrying on 1618
        for hours) and took most of the 7 seconds the Win32 keyer needed on package A.
    #>
    # A plain function: called for every keyed record.
    param($Attempt, [hashtable] $Cache, [string] $Key)
    $items = $Attempt.Items
    if ($null -eq $Cache) {
        $set = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
        foreach ($item in $items) { $null = $set.Add($item.M.PatternId) }
        return , $set
    }
    $entry = $Cache[$Key]
    if ($null -eq $entry -or $entry.Index -ne $Attempt.Index) {
        $entry = [pscustomobject]@{ Index = $Attempt.Index; Set = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal); Read = 0 }
        $Cache[$Key] = $entry
    }
    $count = $items.Count
    for ($i = $entry.Read; $i -lt $count; $i++) { $null = $entry.Set.Add($items[$i].M.PatternId) }
    $entry.Read = $count
    , $entry.Set
}

function Get-ITGuidText {
    <#
    .SYNOPSIS
        The GUID inside a text ({GUID}, {{GUID}} or a bare GUID), in lower case, or nothing.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()][string] $Text)
    if (-not $Text) { return $null }
    if ($Text -match '([0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12})') { return $Matches[1].ToLowerInvariant() }
    $null
}

function Add-ITPendingItem {
    <#
    .SYNOPSIS
        Keeps a record that belongs to the next attempt of an instance (for example a schedule check before a run).
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Changes an in-memory table only.')]
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable] $Pending, [Parameter(Mandatory)][string] $Key, [Parameter(Mandatory)] $Match, [string] $Link = 'sharedId')
    $list = $Pending[$Key]
    if ($null -eq $list) { $list = [System.Collections.Generic.List[object]]::new(); $Pending[$Key] = $list }
    $list.Add([pscustomobject]@{ M = $Match; Link = $Link })
}

function Open-ITInstanceAttempt {
    <#
    .SYNOPSIS
        Opens an attempt on an instance and moves the instance's pending records into it.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Changes in-memory objects only.')]
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Instance, [hashtable] $Pending, [string] $Key, $OpenedBy)
    $attempt = New-ITFlowAttempt -Instance $Instance -OpenedBy $OpenedBy
    if ($null -ne $Pending -and $Key) {
        $list = $Pending[$Key]
        if ($null -ne $list) {
            foreach ($item in $list) { $attempt.Items.Add($item) }
            $Pending.Remove($Key)
        }
    }
    $attempt
}

function Get-ITWin32Instance {
    <#
    .SYNOPSIS
        Win32 and Store app deployments: one instance per app ID, one attempt per evaluation of the app.
    .DESCRIPTION
        Records that carry the app ID attach to it directly (sharedId). Records without it (exit codes, retries,
        hash and unzip lines, the handler's completion) attach to the app whose download or install handler was last
        invoked on the same thread of the same log (threadSequence). An instance is created only from records of the
        app's own processing (detection, applicability, download, install, states), never from the intent list, the
        subgraph line or the GRS line alone; those are kept for the next attempt. An attempt opens at the subgraph
        that lists the app, or at a second download or install handler in the same attempt. The simulated handler is
        noise and never seen here. The registry is attached afterwards (see Complete-ITWin32Instance).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Context)
    $flow = $Context.Knowledge.FlowById['win32App']
    if ($null -eq $flow) { return , @() }
    $ids = 'w32.intent', 'w32.grs', 'w32.priorstate', 'w32.subgraph', 'w32.detect', 'w32.expect', 'w32.applic', 'w32.dl.invoked', 'w32.contentinfo', 'w32.dl.start', 'w32.dl.progress', 'w32.hash', 'w32.decrypt', 'w32.unzip', 'w32.dl.state', 'w32.dl.pendingMI', 'w32.dl.done', 'w32.exec.invoked', 'w32.exec.retry', 'w32.exit', 'w32.exit.type', 'w32.nocodes', 'w32.exit.nomap', 'w32.exit.err', 'w32.sleep', 'w32.exhausted', 'w32.skipdet', 'w32.exec.state', 'w32.exec.done', 'w32.report.payload', 'w32.winget', 'w32.winget.exec', 'w32.winget.install'
    # AgentExecutor logs in the current Windows zone and was missing WinGet lines in six packages: AppWorkload only.
    $items = Get-ITFlowItem -Context $Context -PatternId $ids -Source 'IME:AppWorkload', 'IME:AppActionProcessor'
    $instances = [ordered]@{}
    $pending = @{}
    $threadApp = @{}
    $presentCache = @{}
    # Apps whose kept records include a subgraph line (it opens the next attempt).
    $subgraphWaiting = @{}
    $guidRegex = '([0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12})'
    $unlinked = 0
    $preKinds = @{ 'w32.intent' = 1; 'w32.grs' = 1; 'w32.priorstate' = 1 }
    $threadKinds = @{ 'w32.hash' = 1; 'w32.decrypt' = 1; 'w32.unzip' = 1; 'w32.dl.done' = 1; 'w32.exec.retry' = 1; 'w32.exit' = 1; 'w32.exit.type' = 1; 'w32.exit.nomap' = 1; 'w32.exit.err' = 1; 'w32.sleep' = 1; 'w32.skipdet' = 1; 'w32.exec.done' = 1; 'w32.winget.install' = 1 }
    $threadOpeners = @{ 'w32.dl.invoked' = 1; 'w32.exec.invoked' = 1; 'w32.winget.exec' = 1; 'w32.detect' = 1; 'w32.applic' = 1 }
    $work = @{ 'w32.detect' = 1; 'w32.applic' = 1; 'w32.dl.invoked' = 1; 'w32.dl.start' = 1; 'w32.dl.progress' = 1; 'w32.dl.state' = 1; 'w32.dl.pendingMI' = 1; 'w32.contentinfo' = 1; 'w32.exec.invoked' = 1; 'w32.exec.state' = 1; 'w32.exhausted' = 1; 'w32.winget.exec' = 1; 'w32.winget' = 1 }

    foreach ($match in $items) {
        $id = $match.PatternId
        if ($threadKinds[$id]) {
            $appKey = $threadApp["$($match.Source)|$($match.Thread)"]
            if ($null -eq $appKey -or -not $instances.Contains($appKey)) { $unlinked++; continue }
            $instance = $instances[$appKey]
            $instance.Attempts[$instance.Attempts.Count - 1].Items.Add([pscustomobject]@{ M = $match; Link = 'threadSequence' })
            if ($id -eq 'w32.exec.done') { $threadApp.Remove("$($match.Source)|$($match.Thread)") }
            continue
        }
        if ($id -eq 'w32.report.payload') {
            $message = [string]$match.Record.Message
            foreach ($found in [regex]::Matches($message, '"AppId":"([0-9A-Fa-f-]{36})"')) {
                $appKey = $found.Groups[1].Value.ToLowerInvariant()
                if (-not $instances.Contains($appKey)) { continue }
                $instance = $instances[$appKey]
                # The report belongs to the latest attempt that did work (a re-evaluation that only detected the app
                # can have started since).
                $target = $instance.Attempts[$instance.Attempts.Count - 1]
                for ($i = $instance.Attempts.Count - 1; $i -ge 0; $i--) {
                    $hasWork = $false
                    foreach ($entry in $instance.Attempts[$i].Items) { if ($work[$entry.M.PatternId] -and $entry.M.PatternId -notin 'w32.detect', 'w32.applic') { $hasWork = $true; break } }
                    if ($hasWork) { $target = $instance.Attempts[$i]; break }
                }
                $target.Items.Add([pscustomobject]@{ M = $match; Link = 'sharedId' })
            }
            continue
        }
        $appIds = @()
        if ($id -eq 'w32.intent' -or $id -eq 'w32.subgraph') {
            # Get-ITGuidText for each listed ID, written out: the intent list names every app at every check-in.
            $appIds = @(foreach ($part in ([string]$match.Captures['appIds']).Split(',')) { if ($part -match $guidRegex) { $Matches[1].ToLowerInvariant() } })
        }
        else {
            $guid = Get-ITGuidText ([string]$match.Captures['appId'])
            if ($guid) { $appIds = @($guid) }
        }
        $pendingItem = $null
        foreach ($appKey in $appIds) {
            if ($preKinds[$id] -or $id -eq 'w32.subgraph') {
                # Kept for the app's next attempt; a subgraph opens it once the app's own processing starts. One record
                # object serves every app the record lists (it is never changed).
                if ($null -eq $pendingItem) { $pendingItem = [pscustomobject]@{ M = $match; Link = 'sharedId' } }
                $list = $pending[$appKey]
                if ($null -eq $list) { $list = [System.Collections.Generic.List[object]]::new(); $pending[$appKey] = $list }
                $list.Add($pendingItem)
                if ($id -eq 'w32.subgraph') { $subgraphWaiting[$appKey] = $true }
                continue
            }
            if (-not $work[$id] -and -not $instances.Contains($appKey)) { continue }
            $instance = $instances[$appKey]
            if ($null -eq $instance) {
                $instance = New-ITFlowInstance -Flow $flow -Key $appKey -KeyParts @{ appId = $appKey } -Label $appKey
                $instances[$appKey] = $instance
                $null = Open-ITInstanceAttempt -Instance $instance -Pending $pending -Key $appKey -OpenedBy $match
                $subgraphWaiting.Remove($appKey)
            }
            else {
                $attempt = $instance.Attempts[$instance.Attempts.Count - 1]
                $present = Get-ITAttemptPatternSet $attempt $presentCache $appKey
                $hasWork = $false
                foreach ($name in $present) { if ($work[$name]) { $hasWork = $true; break } }
                $list = $pending[$appKey]
                $open = ($subgraphWaiting[$appKey] -and $hasWork) -or
                    ($id -eq 'w32.dl.invoked' -and ($present.Contains('w32.dl.invoked') -or $present.Contains('w32.exec.invoked'))) -or
                    ($id -eq 'w32.exec.invoked' -and $present.Contains('w32.exec.invoked'))
                if ($open) { $null = Open-ITInstanceAttempt -Instance $instance -Pending $pending -Key $appKey -OpenedBy $match }
                elseif ($null -ne $list) {
                    foreach ($entry in $list) { $attempt.Items.Add($entry) }
                    $pending.Remove($appKey)
                }
                if ($open -or $null -ne $list) { $subgraphWaiting.Remove($appKey) }
            }
            $instance.Attempts[$instance.Attempts.Count - 1].Items.Add([pscustomobject]@{ M = $match; Link = 'sharedId' })
            if ($threadOpeners[$id] -and $null -ne $match.Thread) { $threadApp["$($match.Source)|$($match.Thread)"] = $appKey }
        }
    }
    foreach ($instance in $instances.Values) {
        foreach ($attempt in $instance.Attempts) { foreach ($item in $attempt.Items) { if ($item.M.PatternId -in 'w32.winget', 'w32.winget.exec') { $instance.Variant = (Find-ITItemById -List $flow.Variants -Value 'storeApp'); break } } }
        $instance.Extra['Type'] = $(if ($null -ne $instance.Variant) { 'Store' } else { 'Win32' })
    }
    $Context.Stats['win32.unlinkedThreadRecords'] = $unlinked
    Add-ITBatchReport -Instances @($instances.Values) -Reports (Get-ITPatternMatchList -Index $Context.Index -PatternId 'w32.report.ok') -Context $Context -SkipWhen 'w32.report.payload'

    # Registry entries: attached to the app; apps known only from the registry are kept when written inside the
    # main IME log's window (trap registry-history).
    # Get-ITGuidText is written out in these loops: a registry holds every app and user the device has seen.
    $registry = @{}
    foreach ($id in 'reg.w32.enforcement', 'reg.w32.lastupdated', 'reg.w32.status') {
        foreach ($match in (Get-ITPatternMatchList -Index $Context.Index -PatternId $id)) {
            if (-not ([string]$match.Captures['appId'] -match $guidRegex)) { continue }
            $appKey = $Matches[1].ToLowerInvariant()
            $userKey = $null
            if ([string]$match.Captures['userId'] -match $guidRegex) { $userKey = $Matches[1].ToLowerInvariant() }
            $entryKey = "$userKey|$($match.Captures['revision'])"
            if ($id -eq 'reg.w32.status') { $entryKey = "$userKey|status" }
            $byApp = $registry[$appKey]
            if ($null -eq $byApp) { $byApp = [ordered]@{}; $registry[$appKey] = $byApp }
            $entry = $byApp[$entryKey]
            if ($null -eq $entry) { $entry = @{}; $byApp[$entryKey] = $entry }
            $entry[$id] = $match
        }
    }
    $window = $Context.Coverage['IME:IntuneManagementExtension']
    $windowFirst = $null
    $windowEnd = $null
    # The window ends 30 minutes after the log's last record. The 30 minutes are added where the time is compared, by
    # subtraction: AddMinutes throws for a last record dated at the edge of what a date can hold (12-31-9999 in a log
    # line), and the whole flow was then not followed.
    if ($null -ne $window -and $null -ne $window.FirstUtc -and $null -ne $window.LastUtc) { $windowFirst = $window.FirstUtc; $windowEnd = $window.LastUtc }
    $appKeys = [string[]]@($registry.Keys)
    [Array]::Sort($appKeys, [System.StringComparer]::Ordinal)
    foreach ($appKey in $appKeys) {
        $instance = $instances[$appKey]
        $records = [System.Collections.Generic.List[object]]::new()
        $recent = $false
        foreach ($entry in $registry[$appKey].Values) {
            $enforcement = $entry['reg.w32.enforcement']
            $updated = $entry['reg.w32.lastupdated']
            $written = $null
            if ($null -ne $updated) { $written = ConvertFrom-ITWin32WrittenTime -Match $updated -Window $window -Context $Context }
            $records.Add([pscustomobject]@{ Enforcement = $enforcement; Status = $entry['reg.w32.status']; WrittenUtc = $written })
            if ($null -ne $enforcement -and $null -ne $written -and $null -ne $windowFirst -and $written -ge $windowFirst -and ($written - $windowEnd).TotalMinutes -le 30) { $recent = $true }
        }
        if ($null -eq $instance) {
            if (-not $recent) { continue }
            $instance = New-ITFlowInstance -Flow $flow -Key $appKey -KeyParts @{ appId = $appKey } -Label $appKey
            $instance.Extra['Type'] = 'Win32'
            $instance.Extra['RegistryOnly'] = $true
            $instances[$appKey] = $instance
        }
        $instance.Extra['Registry'] = $records.ToArray()
    }
    , @($instances.Values)
}

function ConvertFrom-ITWin32WrittenTime {
    <#
    .SYNOPSIS
        When a Win32 app's registry state was written: LastUpdatedTimeUtc, UTC, written MM/dd/yyyy HH:mm:ss under
        Win32Apps in every package seen (reg.w32.lastupdated). Another form is read in the device's regional format near
        the end of the main IME log; a value that fits neither is listed as unrecognised and gives no time.
    .NOTES
        Regression: every value was read as a regional date near the end of the log, which gives nothing more than
        14 hours away, so apps whose failure was written days before the collection were left out (package C: four of
        five failed apps written inside the log window).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Match, $Window, [Parameter(Mandatory)] $Context)
    $text = ([string]$Match.Captures['time']).Trim()
    $value = [datetime]::MinValue
    $styles = [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal
    if ([datetime]::TryParseExact($text, 'MM/dd/yyyy HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture, $styles, [ref] $value)) {
        return [datetime]::SpecifyKind($value, [DateTimeKind]::Utc)
    }
    $written = $null
    if ($null -ne $Window -and $null -ne $Window.LastUtc) { $written = ConvertFrom-ITRegionalTime -Text $text -Near $Window.LastUtc }
    if ($null -eq $written) {
        $Context.Index.Unrecognised.Add([pscustomobject]@{ Pattern = 'reg.w32.lastupdated'; Field = 'time'; Value = (Format-ITFoundValue $text); Source = $Match.Source; Flow = 'win32App' })
    }
    $written
}

function Get-ITLobInstance {
    <#
    .SYNOPSIS
        Line-of-business (MSI) deliveries through the MDM channel: one instance per delivery, keyed by the product code
        exactly as it arrived ({GUID} and {{GUID}} are separate deliveries, trap brace-forms), one attempt per 1901.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Context)
    $flow = $Context.Knowledge.FlowById['lobApp']
    if ($null -eq $flow) { return , @() }
    $items = Get-ITFlowItem -Context $Context -PatternId 'lob.created', 'lob.dl.start', 'lob.dl.done', 'lob.install.start', 'lob.install.ok', 'lob.install.fail', 'lob.alert.ok', 'lob.removed'
    $instances = [ordered]@{}
    $byGuid = @{}
    foreach ($match in $items) {
        $raw = $null
        if ($match.PatternId -eq 'lob.alert.ok') {
            $uri = [string]$match.Captures['uri']
            if ($uri -match '/MSI/(.+?)/[^/]*$') { $raw = [uri]::UnescapeDataString($Matches[1]) }
        }
        else { $raw = [string]$match.Captures['productCode'] }
        $guid = Get-ITGuidText $raw
        if (-not $guid) { continue }
        $key = $raw.Trim().ToLowerInvariant()
        $instance = $instances[$key]
        if ($null -eq $instance -and $match.PatternId -ne 'lob.created') {
            # Same GUID in another brace form: the delivery it belongs to is the latest one with that GUID.
            $candidates = $byGuid[$guid]
            if ($null -ne $candidates -and $candidates.Count -gt 0) { $instance = $candidates[$candidates.Count - 1] }
        }
        if ($match.PatternId -eq 'lob.created' -or $null -eq $instance) {
            if ($null -eq $instance) {
                $instance = New-ITFlowInstance -Flow $flow -Key $key -KeyParts @{ productCode = $key } -Label $raw.Trim()
                $instance.Extra['Guid'] = $guid
                $instance.Extra['Type'] = 'LOB'
                $instances[$key] = $instance
                $list = $byGuid[$guid]
                if ($null -eq $list) { $list = [System.Collections.Generic.List[object]]::new(); $byGuid[$guid] = $list }
                $list.Add($instance)
            }
            $null = New-ITFlowAttempt -Instance $instance -OpenedBy $match
        }
        if ($instance.Attempts.Count -eq 0) { $null = New-ITFlowAttempt -Instance $instance -OpenedBy $match }
        if ($match.PatternId -eq 'lob.removed') { $instance.Extra['RemovedUtc'] = $match.TimeUtc; continue }
        $instance.Attempts[$instance.Attempts.Count - 1].Items.Add([pscustomobject]@{ M = $match; Link = 'sharedId' })
    }
    foreach ($list in $byGuid.Values) {
        if ($list.Count -lt 2) { continue }
        foreach ($instance in $list) { $instance.Extra['Duplicates'] = @($list | Where-Object { $_ -ne $instance } | ForEach-Object { $_.Label }) }
    }
    , @($instances.Values)
}

function Get-ITScriptInstance {
    <#
    .SYNOPSIS
        Platform scripts: one instance per policy and user, one attempt per run (download count record, or a second
        processing record).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Context)
    $flow = $Context.Knowledge.FlowById['platformScript']
    if ($null -eq $flow) { return , @() }
    $items = Get-ITFlowItem -Context $Context -PatternId 'ps.dlcount', 'ps.maxrun', 'ps.processing', 'ps.decrypt', 'ps.exec', 'ps.result', 'ps.fail.details', 'ps.report', 'apdp.ps.status'
    $instances = [ordered]@{}
    $threadKey = @{}
    $latestByPolicy = @{}
    $presentCache = @{}
    foreach ($match in $items) {
        $id = $match.PatternId
        $thread = "$($match.Source)|$($match.Thread)"
        if ($id -eq 'ps.fail.details' -or $id -eq 'ps.report') {
            $key = $threadKey[$thread]
            if ($null -eq $key) { continue }
            $instance = $instances[$key]
            $instance.Attempts[$instance.Attempts.Count - 1].Items.Add([pscustomobject]@{ M = $match; Link = 'threadSequence' })
            if ($id -eq 'ps.report') { $threadKey.Remove($thread) }
            continue
        }
        $policy = Get-ITGuidText ([string]$match.Captures['policyId'])
        if (-not $policy) { continue }
        $user = Get-ITGuidText ([string]$match.Captures['userId'])
        if (-not $user) {
            # Decryption and device preparation status carry the policy only: the policy's latest instance.
            $key = $latestByPolicy[$policy]
            if ($null -eq $key) { continue }
        }
        else { $key = "$policy|$user" }
        $instance = $instances[$key]
        if ($null -eq $instance) {
            $instance = New-ITFlowInstance -Flow $flow -Key $key -KeyParts @{ policyId = $policy; userId = $user } -Label $policy
            $instance.Extra['PolicyId'] = $policy
            $instance.Extra['UserId'] = $user
            $instances[$key] = $instance
            $null = New-ITFlowAttempt -Instance $instance -OpenedBy $match
        }
        else {
            $present = Get-ITAttemptPatternSet $instance.Attempts[$instance.Attempts.Count - 1] $presentCache $key
            if (($id -eq 'ps.dlcount' -and ($present.Contains('ps.processing') -or $present.Contains('ps.result') -or $present.Contains('ps.dlcount'))) -or ($id -eq 'ps.processing' -and $present.Contains('ps.processing'))) {
                $null = New-ITFlowAttempt -Instance $instance -OpenedBy $match
            }
        }
        $latestByPolicy[$policy] = $key
        if ($id -eq 'ps.maxrun') { $instance.Extra['MaxRun'] = $match }
        $instance.Attempts[$instance.Attempts.Count - 1].Items.Add([pscustomobject]@{ M = $match; Link = 'sharedId' })
        if ($null -ne $match.Thread -and $id -in 'ps.processing', 'ps.exec', 'ps.result') { $threadKey[$thread] = $key }
    }
    foreach ($match in (Get-ITPatternMatchList -Index $Context.Index -PatternId 'reg.ps.result')) {
        $policy = Get-ITGuidText ([string]$match.Captures['policyId'])
        $user = Get-ITGuidText ([string]$match.Captures['userId'])
        $instance = $instances["$policy|$user"]
        if ($null -ne $instance) { $instance.Extra['Registry'] = $match }
    }
    , @($instances.Values)
}

function Get-ITRemediationInstance {
    <#
    .SYNOPSIS
        Remediations: one instance per policy, one attempt per run (hs.processing). Schedule records before a run join
        it; thread records attach to the run in progress on the same thread.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Context)
    $flow = $Context.Knowledge.FlowById['remediation']
    if ($null -eq $flow) { return , @() }
    $items = Get-ITFlowItem -Context $Context -PatternId 'hs.sched', 'hs.filter', 'hs.runnow', 'hs.runlater', 'hs.processing', 'hs.exit', 'hs.pre', 'hs.noremed', 'hs.remed.start', 'hs.remed.exit', 'hs.post', 'hs.stderr', 'hs.ioerr', 'hs.result', 'hs.report.ok'
    $instances = [ordered]@{}
    $pending = @{}
    $threadKey = @{}
    $laterChecks = @{}
    $reports = [System.Collections.Generic.List[object]]::new()
    $guidRegex = '([0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12})'
    $scheduleKinds = @{ 'hs.sched' = 1; 'hs.runnow' = 1; 'hs.runlater' = 1; 'hs.filter' = 1 }
    $threadKinds = @{ 'hs.exit' = 1; 'hs.noremed' = 1; 'hs.remed.start' = 1; 'hs.remed.exit' = 1; 'hs.stderr' = 1; 'hs.ioerr' = 1 }
    foreach ($match in $items) {
        $id = $match.PatternId
        if ($id -eq 'hs.report.ok') { $reports.Add($match); continue }
        if ($threadKinds[$id]) {
            $key = $threadKey["$($match.Source)|$($match.Thread)"]
            if ($null -eq $key) { continue }
            $instance = $instances[$key]
            $instance.Attempts[$instance.Attempts.Count - 1].Items.Add([pscustomobject]@{ M = $match; Link = 'threadSequence' })
            continue
        }
        # Get-ITGuidText and Add-ITPendingItem written out: a schedule check is logged for every policy every hour.
        if (-not ([string]$match.Captures['policyId'] -match $guidRegex)) { continue }
        $policy = $Matches[1].ToLowerInvariant()
        if ($scheduleKinds[$id]) {
            $list = $pending[$policy]
            if ($null -eq $list) { $list = [System.Collections.Generic.List[object]]::new(); $pending[$policy] = $list }
            $list.Add([pscustomobject]@{ M = $match; Link = 'sharedId' })
            continue
        }
        $instance = $instances[$policy]
        if ($id -eq 'hs.processing' -or $null -eq $instance) {
            if ($null -eq $instance) {
                $instance = New-ITFlowInstance -Flow $flow -Key $policy -KeyParts @{ policyId = $policy } -Label $policy
                $instances[$policy] = $instance
            }
            $null = Open-ITInstanceAttempt -Instance $instance -Pending $pending -Key $policy -OpenedBy $match
        }
        if ($id -eq 'hs.result') { $instance.Extra['UserId'] = Get-ITGuidText ([string]$match.Captures['userId']) }
        $instance.Attempts[$instance.Attempts.Count - 1].Items.Add([pscustomobject]@{ M = $match; Link = 'sharedId' })
        if ($id -eq 'hs.processing' -and $null -ne $match.Thread) { $threadKey["$($match.Source)|$($match.Thread)"] = $policy }
    }
    # Schedule checks after the latest run (not due, filtered) are counted, not drawn; a policy with only those has one
    # attempt holding them. The policies are taken in ordinal order: a hashtable's key order follows the string hash,
    # which differs between the editions and, in PowerShell 7, between runs (regression: package E3's scripts were
    # listed in another order in each edition).
    $pendingPolicies = [string[]]@($pending.Keys)
    [Array]::Sort($pendingPolicies, [System.StringComparer]::Ordinal)
    foreach ($policy in $pendingPolicies) {
        $instance = $instances[$policy]
        if ($null -eq $instance) {
            $instance = New-ITFlowInstance -Flow $flow -Key $policy -KeyParts @{ policyId = $policy } -Label $policy
            $instances[$policy] = $instance
            $null = Open-ITInstanceAttempt -Instance $instance -Pending $pending -Key $policy
        }
        else { $laterChecks[$policy] = $pending[$policy].Count }
    }
    foreach ($policy in $laterChecks.Keys) { $instances[$policy].Extra['LaterScheduleChecks'] = $laterChecks[$policy] }
    Add-ITBatchReport -Instances @($instances.Values) -Reports $reports.ToArray() -Context $Context
    , @($instances.Values)
}

function Get-ITCspKey {
    <#
    .SYNOPSIS
        The key of a CSP setting: area/policy from a Policy CSP URI or from the 8xx fields; the URI for other CSPs.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] $Match)
    $uri = [string]$Match.Captures['uri']
    if ($uri) {
        if ($uri -match '(?i)/Vendor/MSFT/Policy/Config/([^/]+)/([^/]+)') { return "$($Matches[1])/$($Matches[2])" }
        return $uri.Trim()
    }
    $area = [string]$Match.Captures['area']
    $policy = [string]$Match.Captures['policy']
    if ($area -and $policy) { return "$($area.Trim())/$($policy.Trim())" }
    $null
}

function Get-ITCspInstance {
    <#
    .SYNOPSIS
        Policy settings applied through a CSP: one instance per setting, attempts are its events within one minute. A
        UserRights failure (4100) belongs to the UserRights setting whose CSP event comes next after it in the channel,
        within a minute (eventSequence); only the UserRights area sets user rights. In packages A and C every 4100 (388
        and 249) is written just before its setting's 806 and 821, in the same millisecond. A 4100 without one is not
        linked, and Limits says how many were not. The sync session around an attempt is linked by time only (Possible).
    .NOTES
        Regression: a 4100 was joined to whatever setting came before it, so in package C the device encryption setting
        (0x80310020), whose events came just before a 4100, was reported with the UserRights code 0x80070032. A first
        fix looked for the UserRights setting before the 4100 and linked none in A and C.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Context, $Sessions)
    $flow = $Context.Knowledge.FlowById['cspPolicy']
    if ($null -eq $flow) { return , @() }
    $items = Get-ITFlowItem -Context $Context -PatternId 'csp.set.ok', 'csp.cmdfail', 'csp.merge.fail', 'csp.set.fail', 'csp.precheck.fail', 'csp.merge.incomplete', 'csp.userrights.fail'
    $instances = [ordered]@{}
    # UserRights failures (4100) waiting for the next UserRights setting's event.
    $waitingRights = [System.Collections.Generic.List[object]]::new()
    $unlinkedRights = 0
    foreach ($match in $items) {
        if ($match.PatternId -eq 'csp.userrights.fail') {
            if ($null -eq $match.TimeUtc) { $unlinkedRights++ } else { $waitingRights.Add($match) }
            continue
        }
        $key = Get-ITCspKey -Match $match
        if (-not $key) { continue }
        $instance = $instances[$key]
        if ($null -eq $instance) {
            $instance = New-ITFlowInstance -Flow $flow -Key $key -KeyParts @{ uri = $key } -Label $key
            $instances[$key] = $instance
        }
        $attempt = $null
        if ($instance.Attempts.Count -gt 0) {
            $attempt = $instance.Attempts[$instance.Attempts.Count - 1]
            $first = $attempt.Items[0].M
            if ($null -eq $match.TimeUtc -or $null -eq $first.TimeUtc -or ($match.TimeUtc - $first.TimeUtc).TotalSeconds -gt 60) { $attempt = $null }
        }
        if ($null -eq $attempt) { $attempt = New-ITFlowAttempt -Instance $instance -OpenedBy $match }
        if ($waitingRights.Count -gt 0 -and $key.StartsWith('UserRights/', [System.StringComparison]::OrdinalIgnoreCase)) {
            # The failures of the minute before this event are this setting's; older ones found no setting.
            foreach ($failure in $waitingRights) {
                if ($null -ne $match.TimeUtc -and [Math]::Abs(($match.TimeUtc - $failure.TimeUtc).TotalSeconds) -le 60) { $attempt.Items.Add([pscustomobject]@{ M = $failure; Link = 'eventSequence' }) }
                else { $unlinkedRights++ }
            }
            $waitingRights.Clear()
        }
        $attempt.Items.Add([pscustomobject]@{ M = $match; Link = 'sharedId' })
    }
    $unlinkedRights += $waitingRights.Count
    $Context.Stats['csp.unlinkedUserRights'] = $unlinkedRights
    if ($unlinkedRights -gt 0) {
        $Context.Limits.Add("$unlinkedRights UserRights failure event(s) (4100) had no UserRights setting's event within the minute after them, so they are not linked to a setting.")
    }
    if ($null -ne $Sessions -and $Sessions.Count -gt 0) {
        foreach ($instance in $instances.Values) {
            foreach ($attempt in $instance.Attempts) {
                $time = $attempt.Items[0].M.TimeUtc
                if ($null -eq $time) { continue }
                foreach ($session in $Sessions) {
                    if ($null -eq $session.Start.TimeUtc -or $null -eq $session.End -or $null -eq $session.End.TimeUtc) { continue }
                    if ($time -ge $session.Start.TimeUtc -and $time -le $session.End.TimeUtc) {
                        $attempt.Items.Add([pscustomobject]@{ M = $session.Start; Link = 'timeOnly' })
                        $attempt.Items.Add([pscustomobject]@{ M = $session.End; Link = 'timeOnly' })
                        break
                    }
                }
            }
        }
    }
    , @($instances.Values)
}

function Get-ITSingleInstance {
    <#
    .SYNOPSIS
        A flow with one instance and one attempt holding the records of some patterns (compliance readings, Autopilot).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Context, [Parameter(Mandatory)][string] $FlowId, [Parameter(Mandatory)][string] $Key, [Parameter(Mandatory)][string[]] $PatternId, [string] $Label)
    $flow = $Context.Knowledge.FlowById[$FlowId]
    if ($null -eq $flow) { return $null }
    $items = Get-ITFlowItem -Context $Context -PatternId $PatternId
    if ($items.Count -eq 0) { return $null }
    $instance = New-ITFlowInstance -Flow $flow -Key $Key -Label $(if ($Label) { $Label } else { $Key })
    $attempt = New-ITFlowAttempt -Instance $instance
    foreach ($match in $items) {
        $link = $match.Pattern.Link
        if (-not $link) { $link = 'sharedId' }
        $attempt.Items.Add([pscustomobject]@{ M = $match; Link = $link })
    }
    $instance
}

function Get-ITSyncInstance {
    <#
    .SYNOPSIS
        MDM sync: one instance, one attempt per session (208 to its 209, eventSequence). Push, retry and token records
        join the session they fall in, or the next one.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Context)
    $flow = $Context.Knowledge.FlowById['mdmSync']
    if ($null -eq $flow) { return $null }
    $items = Get-ITFlowItem -Context $Context -PatternId 'sync.start', 'sync.push', 'sync.token.fail', 'sync.send.fail', 'sync.retry', 'sync.retry.ok', 'sync.end'
    if ($items.Count -eq 0) { return $null }
    $instance = New-ITFlowInstance -Flow $flow -Key 'mdmSync' -Label 'MDM sync'
    $pending = @{}
    $open = $null
    $sessions = [System.Collections.Generic.List[object]]::new()
    foreach ($match in $items) {
        switch ($match.PatternId) {
            'sync.start' {
                $open = Open-ITInstanceAttempt -Instance $instance -Pending $pending -Key 'next' -OpenedBy $match
                $open.Items.Add([pscustomobject]@{ M = $match; Link = 'sharedId' })
                $sessions.Add([pscustomobject]@{ Start = $match; End = $null; Attempt = $open })
            }
            'sync.end' {
                if ($null -eq $open) { continue }
                $open.Items.Add([pscustomobject]@{ M = $match; Link = 'eventSequence' })
                $sessions[$sessions.Count - 1].End = $match
                $open = $null
            }
            default {
                $link = $(if ($match.PatternId -eq 'sync.send.fail') { 'eventSequence' } else { 'sharedId' })
                if ($null -ne $open) { $open.Items.Add([pscustomobject]@{ M = $match; Link = $link }) }
                else { Add-ITPendingItem -Pending $pending -Key 'next' -Match $match -Link $link }
            }
        }
    }
    $instance.Extra['Sessions'] = $sessions.ToArray()
    $instance
}

function Get-ITCheckInInstance {
    <#
    .SYNOPSIS
        IME check-in: one instance, one attempt per request (a thread sequence from ime.req.start). The reply line can be
        logged on another thread: ime.req.ok joins the latest request without an end. Agent start, certificates,
        location and policy records join the latest request.

        A token the agent did not get (ime.token.fail) can come without any request after it: the agent stops there.
        When it is the last thing the log says about tokens, it is an attempt of its own, so that the flow shows the
        failed step and not the last request that worked.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Context)
    $flow = $Context.Knowledge.FlowById['imeCheckIn']
    if ($null -eq $flow) { return $null }
    $items = Get-ITFlowItem -Context $Context -PatternId 'ime.start', 'ime.cert.count', 'ime.req.start', 'ime.cert.add', 'ime.token.ok', 'ime.token.fail', 'ime.usertoken.fail', 'ime.loc.ok', 'ime.req.send', 'ime.tls', 'ime.req.webex', 'ime.req.statuscode', 'ime.req.noproxy', 'ime.req.dns', 'ime.req.ok', 'ime.appcheckin', 'ps.got', 'hs.got' -Source 'IME:IntuneManagementExtension', 'IME:HealthScripts'
    if ($items.Count -eq 0) { return $null }
    $instance = New-ITFlowInstance -Flow $flow -Key 'imeCheckIn' -Label 'IME check-in'
    $byThread = @{}
    $pending = @{}
    $unended = [System.Collections.Generic.List[object]]::new()
    foreach ($match in $items) {
        $thread = "$($match.Source)|$($match.Thread)"
        switch ($match.PatternId) {
            'ime.req.start' {
                $attempt = Open-ITInstanceAttempt -Instance $instance -Pending $pending -Key 'next' -OpenedBy $match
                $attempt.Items.Add([pscustomobject]@{ M = $match; Link = 'sharedId' })
                $byThread[$thread] = $attempt
                $unended.Add($attempt)
            }
            { $_ -in 'ime.req.ok', 'ime.req.webex', 'ime.req.noproxy' } {
                $attempt = $byThread[$thread]
                $link = 'threadSequence'
                if ($null -eq $attempt -and $match.PatternId -eq 'ime.req.ok' -and $unended.Count -gt 0) { $attempt = $unended[$unended.Count - 1]; $link = 'timeOnly' }
                if ($null -eq $attempt) { Add-ITPendingItem -Pending $pending -Key 'next' -Match $match; continue }
                $attempt.Items.Add([pscustomobject]@{ M = $match; Link = $link })
                $attempt.Closed = $true
                $null = $unended.Remove($attempt)
                $byThread.Remove($thread)
            }
            { $_ -in 'ime.cert.add', 'ime.token.ok', 'ime.token.fail', 'ime.usertoken.fail', 'ime.req.send', 'ime.tls', 'ime.req.statuscode' } {
                $attempt = $byThread[$thread]
                if ($null -eq $attempt) { Add-ITPendingItem -Pending $pending -Key 'next' -Match $match -Link 'threadSequence'; continue }
                $attempt.Items.Add([pscustomobject]@{ M = $match; Link = 'threadSequence' })
            }
            default {
                if ($instance.Attempts.Count -gt 0) { $instance.Attempts[$instance.Attempts.Count - 1].Items.Add([pscustomobject]@{ M = $match; Link = 'timeOnly' }) }
                else { Add-ITPendingItem -Pending $pending -Key 'next' -Match $match -Link 'timeOnly' }
            }
        }
    }
    if ($pending.Count -gt 0) {
        if ($instance.Attempts.Count -gt 0 -and -not (Test-ITTokenFailedLast -Items $pending['next'])) { foreach ($item in $pending['next']) { $instance.Attempts[$instance.Attempts.Count - 1].Items.Add($item) } }
        else { $null = Open-ITInstanceAttempt -Instance $instance -Pending $pending -Key 'next' }
    }
    $instance
}

function Test-ITTokenFailedLast {
    <#
    .SYNOPSIS
        Whether the last record about the agent's token among these items of an attempt is a failure with a code the token
        step knows (its rule for ime.token.fail in IssueFlows.json has the same codes).
    #>
    # A plain function: it is called for every check-in attempt.
    param($Items)
    $failed = $false
    foreach ($item in $Items) {
        if ($item.M.PatternId -eq 'ime.token.ok') { $failed = $false }
        elseif ($item.M.PatternId -eq 'ime.token.fail') { $failed = [string]$item.M.Captures['errorCode'] -match '^33996144(?:65|76)$' }
    }
    $failed
}

function Get-ITEnrollmentInstance {
    <#
    .SYNOPSIS
        Enrollment: one instance; an attempt opens at a certificate policy or enrollment request (4 or 8) after a
        completed set, and ends at 72. Each attempt gets Kind, Basis and Renewal (Get-ITEnrollmentKind).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Context)
    $flow = $Context.Knowledge.FlowById['enrollment']
    if ($null -eq $flow) { return $null }
    $items = Get-ITFlowItem -Context $Context -PatternId 'enr.certpolicy.sent', 'enr.certpolicy.fail', 'enr.certpolicy.ok', 'enr.request.sent', 'enr.request.fail', 'enr.response', 'enr.omadm', 'enr.provisioned', 'enr.ok', 'enr.esp'
    if ($items.Count -eq 0) { return $null }
    $instance = New-ITFlowInstance -Flow $flow -Key 'enrollment' -Label 'Enrollment'
    $attempt = $null
    foreach ($match in $items) {
        $id = $match.PatternId
        if ($null -eq $attempt -or ($id -eq 'enr.certpolicy.sent') -or ($id -eq 'enr.request.sent' -and (Get-ITAttemptPatternSet -Attempt $attempt).Contains('enr.request.sent'))) {
            if ($null -eq $attempt -or $attempt.Items.Count -gt 0) { $attempt = New-ITFlowAttempt -Instance $instance -OpenedBy $match }
        }
        $attempt.Items.Add([pscustomobject]@{ M = $match; Link = 'eventSequence' })
        if ($id -eq 'enr.ok') { $attempt.Closed = $true }
    }
    $enrolled = [bool[]]@(foreach ($attempt in $instance.Attempts) { (Get-ITAttemptPatternSet -Attempt $attempt).Contains('enr.ok') })
    $kinds = @(Get-ITEnrollmentKind -Enrolled $enrolled -DeviceState ([string](Get-ITPropertyValue (Get-ITPropertyValue $Context 'DeviceEnrollment') 'State')))
    for ($i = 0; $i -lt $instance.Attempts.Count; $i++) {
        $attempt = $instance.Attempts[$i]
        $attempt | Add-Member -NotePropertyName Kind -NotePropertyValue $kinds[$i].Kind
        $attempt | Add-Member -NotePropertyName Basis -NotePropertyValue $kinds[$i].Basis
        # Only an attempt known to be an enrollment decides the outcome of the flow (Get-ITDecidingAttempt).
        $attempt | Add-Member -NotePropertyName Renewal -NotePropertyValue ($kinds[$i].Kind -ne 'Enrollment')
    }
    $instance
}

function Get-ITEnrollmentKind {
    <#
    .SYNOPSIS
        What each set of enrollment events is: Enrollment, Renewal (of the device certificate) or Unknown, with the basis.
    .DESCRIPTION
        The same events (certificate policy, request, response) are written for an enrollment and for a renewal of the
        device certificate. Only an enrollment ends with 'enrolled' (72). A set without it is a renewal only when the
        device was enrolled (owner decision of 25 December 2026): before, every such set was called a renewal, so a
        device that never enrolled showed 'Certificate renewal request failed', Low, for a refused enrollment.

        Kind and Basis of a set, the sets in the order they happened:
        - Enrollment, Enrolled: the set ends with 'enrolled'.
        - Renewal, EarlierEnrollment: an earlier set in the log enrolled the device.
        - Unknown, RemovedSince: as above, but no later set enrolled the device and it is not enrolled at collection
          (-DeviceState None). The enrollment was removed at a time the package does not give, so the set can be a renewal
          from before that or a failed attempt to enroll again.
        - Enrollment, BeforeEnrollment: no earlier set enrolled the device and a later one did: an attempt before the one
          that worked.
        - No set in the log enrolled the device, so the device's state at collection decides (-DeviceState, from the
          Enrollments registry key, Get-ITIdentityEnrollment):
          - None: Enrollment, NotEnrolled.
          - Intune: Renewal, EnrolledNow. The set that enrolled the device is no longer in the log.
          - OtherProvider: Unknown, OtherProduct. The set can be that product's renewal or a failed enrollment in Intune.
          - anything else: Unknown, NotKnown.
    .PARAMETER Enrolled
        For each set, whether it ends with 'enrolled'.
    #>
    [CmdletBinding()]
    param([AllowEmptyCollection()][bool[]] $Enrolled = @(), [AllowNull()][AllowEmptyString()][string] $DeviceState)
    $any = $Enrolled -contains $true
    $latest = [Array]::LastIndexOf($Enrolled, $true)
    $before = $false
    for ($i = 0; $i -lt $Enrolled.Count; $i++) {
        if ($Enrolled[$i]) { $before = $true; [pscustomobject]@{ Kind = 'Enrollment'; Basis = 'Enrolled' }; continue }
        if ($before -and $i -gt $latest -and $DeviceState -eq 'None') { [pscustomobject]@{ Kind = 'Unknown'; Basis = 'RemovedSince' }; continue }
        if ($before) { [pscustomobject]@{ Kind = 'Renewal'; Basis = 'EarlierEnrollment' }; continue }
        if ($any) { [pscustomobject]@{ Kind = 'Enrollment'; Basis = 'BeforeEnrollment' }; continue }
        switch ($DeviceState) {
            'None' { [pscustomobject]@{ Kind = 'Enrollment'; Basis = 'NotEnrolled' } }
            'Intune' { [pscustomobject]@{ Kind = 'Renewal'; Basis = 'EnrolledNow' } }
            'OtherProvider' { [pscustomobject]@{ Kind = 'Unknown'; Basis = 'OtherProduct' } }
            default { [pscustomobject]@{ Kind = 'Unknown'; Basis = 'NotKnown' } }
        }
    }
}

function Get-ITUpdateInstance {
    <#
    .SYNOPSIS
        Windows Update installs: one instance per update ID, one attempt per install start (43). A restart request
        (1074) and an operating system start (12) join the attempts that are open in the System channel's record order.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseLiteralInitializerForHashtable', '', Justification = 'Update titles are compared as written; a literal is case-insensitive.')]
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Context)
    $flow = $Context.Knowledge.FlowById['windowsUpdate']
    if ($null -eq $flow) { return , @() }
    $items = Get-ITFlowItem -Context $Context -PatternId 'wu.sys', 'wu.op', 'wu.restart', 'sys.boot'
    $instances = [ordered]@{}
    # The same description (a Store package name, or an update title) under a new update ID is the same update tried
    # again (presence rule 'same description'): its attempts join the first instance with that description.
    $byTitle = New-Object System.Collections.Hashtable ([System.StringComparer]::Ordinal)
    $open = [System.Collections.Generic.List[object]]::new()
    foreach ($match in $items) {
        if ($match.PatternId -in 'wu.restart', 'sys.boot') {
            # A restart and the start after it join the installs open at that point in the channel's record order. An
            # install takes one restart: after the start it waits for its 19 or 20 only.
            $closed = [System.Collections.Generic.List[object]]::new()
            foreach ($attempt in $open) {
                $attempt.Items.Add([pscustomobject]@{ M = $match; Link = 'eventSequence' })
                if ($match.PatternId -eq 'sys.boot') { $closed.Add($attempt) }
            }
            foreach ($attempt in $closed) { $null = $open.Remove($attempt) }
            continue
        }
        $update = Get-ITGuidText ([string]$match.Captures['updateId'])
        if (-not $update) { continue }
        $title = [string]$match.Captures['title']
        $instance = $instances[$update]
        if ($null -eq $instance -and $title) {
            $instance = $byTitle[$title]
            if ($null -ne $instance) {
                $instances[$update] = $instance
                $instance.Extra['UpdateIds'].Add($update)
            }
        }
        if ($null -eq $instance) {
            $instance = New-ITFlowInstance -Flow $flow -Key $update -KeyParts @{ updateId = $update } -Label $(if ($title) { $title } else { $update })
            $instance.Extra['UpdateIds'] = [System.Collections.Generic.List[string]]::new()
            $instance.Extra['UpdateIds'].Add($update)
            $instances[$update] = $instance
        }
        elseif (-not $instance.Extra['TitleSet'] -and $title) { $instance.Label = $title }
        if ($title) {
            $instance.Extra['TitleSet'] = $true
            if (-not $byTitle.ContainsKey($title)) { $byTitle[$title] = $instance }
        }
        $eventId = [string]$match.Captures['eventId']
        $attempt = $null
        if ($instance.Attempts.Count -gt 0) { $attempt = $instance.Attempts[$instance.Attempts.Count - 1] }
        if ($match.PatternId -eq 'wu.sys' -and $eventId -eq '43') {
            $attempt = New-ITFlowAttempt -Instance $instance -OpenedBy $match
            $open.Add($attempt)
        }
        elseif ($null -eq $attempt) { $attempt = New-ITFlowAttempt -Instance $instance -OpenedBy $match }
        $attempt.Items.Add([pscustomobject]@{ M = $match; Link = 'sharedId' })
        if ($match.PatternId -eq 'wu.sys' -and $eventId -in '19', '20') { $null = $open.Remove($attempt) }
    }
    # Each instance once (several update IDs can point to it). Not a HashSet: custom objects share one hash code.
    $unique = [System.Collections.Generic.List[object]]::new()
    foreach ($instance in $instances.Values) {
        if ($instance.Extra['Listed']) { continue }
        $instance.Extra['Listed'] = $true
        $unique.Add($instance)
    }
    foreach ($instance in $unique) { $instance.Extra.Remove('Listed') }
    , $unique.ToArray()
}

function Add-ITBatchReport {
    <#
    .SYNOPSIS
        Ties batch reports (records without IDs, such as w32.report.ok and hs.report.ok) to attempts by time: the first
        report after an attempt's last record, within timeRules.nextBatchReport (link timeOnly: Possible at most).
        Attempts that already hold a record of -SkipWhen (a report that names the ID) are left alone.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Changes in-memory objects only.')]
    [CmdletBinding()]
    param([AllowEmptyCollection()][object[]] $Instances, [AllowEmptyCollection()][object[]] $Reports, [Parameter(Mandatory)] $Context, [string] $SkipWhen)
    if ($Reports.Count -eq 0) { return }
    $window = [int](Get-ITPropertyValue (Get-ITPropertyValue $Context.Knowledge.TimeRules 'nextBatchReport') 'windowMinutes')
    if ($window -le 0) { $window = 15 }
    foreach ($instance in $Instances) {
        foreach ($attempt in $instance.Attempts) {
            $last = $null
            $skip = $false
            foreach ($item in $attempt.Items) {
                if ($SkipWhen -and $item.M.PatternId -eq $SkipWhen) { $skip = $true; break }
                if ($null -ne $item.M.TimeUtc -and ($null -eq $last -or $item.M.SortKey -gt $last.SortKey)) { $last = $item.M }
            }
            if ($skip -or $null -eq $last) { continue }
            foreach ($report in $Reports) {
                if ($report.SortKey -gt $last.SortKey -and $null -ne $report.TimeUtc -and ($report.TimeUtc - $last.TimeUtc).TotalMinutes -le $window) {
                    $attempt.Items.Add([pscustomobject]@{ M = $report; Link = 'timeOnly' })
                    break
                }
            }
        }
    }
}
