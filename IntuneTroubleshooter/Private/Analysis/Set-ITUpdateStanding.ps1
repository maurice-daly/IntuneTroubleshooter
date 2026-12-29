function Get-ITUpdateKind {
    <#
    .SYNOPSIS
        What an update is, from its title: its type, its version, and the series its versions belong to.
    .DESCRIPTION
        Type is 'Store app' (the title starts with a 12-character Store ID), 'Driver' ('<maker> - <class> - <version>' or
        '<maker> <class> Driver Update (<version>)', and no KB number) or 'Windows update'.

        A series is updates where a higher version takes the place of a lower one:
        - cumulative updates of one Windows version, whose title ends in the build: '(26300.10191)' with '(26300.10185)'.
        - updates with one KB number and a version in the title, such as Defender's KB2267602.
        A driver has no series: drivers of one maker and class can be for different devices.
    #>
    [CmdletBinding()]
    param([AllowNull()][AllowEmptyString()][string] $Title)
    $kind = [pscustomobject]@{ Type = 'Windows update'; Kb = $null; Version = $null; Series = $null; Build = $null; ShortName = $Title; Provider = $null; Class = $null }
    if ($Title -cmatch '^9[A-Z0-9]{11}-') { $kind.Type = 'Store app'; return $kind }
    if ($Title -match '\bKB(\d{6,})\b') { $kind.Kb = "KB$($Matches[1])" }
    elseif ($Title -match '^(?<maker>.+?) - (?<class>[\w ]+?) - (?:.+ - )?(?<version>\d+(?:\.\d+){1,3})$' -or $Title -match '^(?<maker>.+) (?<class>\w+) Driver Update \((?<version>\d+(?:\.\d+){1,3})\)$') {
        $kind.Type = 'Driver'
        $kind.Provider = $Matches['maker']
        $kind.Class = $Matches['class']
        $kind.Version = $Matches['version']
        return $kind
    }
    # A setup or Safe OS dynamic update carries a build too, but does not set the build of Windows.
    if ($Title -match '\((\d{5}\.\d+)\)\s*$' -and $Title -notmatch 'Dynamic Update') {
        $kind.Build = $Matches[1]
        $kind.Version = $Matches[1]
        $kind.Series = "build|$(($Matches[1] -split '\.')[0])"
    }
    elseif ($kind.Kb -and $Title -match '(?:\bVersion |\bv)(\d+(?:\.\d+){1,3})\b') {
        $kind.Version = $Matches[1]
        $kind.Series = "kb|$($kind.Kb)"
    }
    if ($kind.Kb) { $kind.ShortName = "$($kind.Kb)$(if ($kind.Version) { " ($($kind.Version))" })" }
    $kind
}

function Set-ITUpdateStanding {
    <#
    .SYNOPSIS
        Works out for each failed update whether it is an open issue or an earlier failure, and why.
    .DESCRIPTION
        The latest record of an update can be a failure of months ago that no longer means anything. Only what the package
        proves is said (docs/ISSUE-FLOWS.md, Windows Update). For an update whose latest attempt failed, the first that
        applies:

        1. Windows' own list of offered updates (Context.Updates, when it was read whole). In the list: still present,
           'Still offered'. Not in the list, and Windows has scanned since the last attempt: earlier, 'No longer
           offered'. Store apps are not on that list, so they are judged from the event log.
        2. A newer version of the same series was installed later: earlier, 'Newer version installed'.
        3. A newer version of the same series fails too, and is an open issue: earlier, 'Newer version also fails'. It makes
           no finding of its own; the newest version's finding names it (Extra.EarlierVersions).
        4. Not tried again for limits.updateNotTriedDays days while other updates of its type were installed: earlier,
           'Not tried since' with the date.
        5. Otherwise still present: the latest record is a failure.

        A cumulative update that Windows Update recorded as installed, while Windows has started since and its build is
        still lower, is an open issue before all of these: 'Success did not last' (Extra.NotKept, rule WU-002).

        Sets Extra Type (for the views), Standing (State, Label, Why, ReplacedBy), EarlierVersions and NotKept. Dates are
        UTC, as the text beside them.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Changes in-memory objects only.')]
    [CmdletBinding()]
    param([AllowEmptyCollection()][object[]] $Instances, [Parameter(Mandatory)] $Context)
    $culture = [Globalization.CultureInfo]::InvariantCulture
    $day = { param([datetime] $Time) $Time.ToString('d MMM yyyy', $culture) }
    $facts = Get-ITPropertyValue $Context 'Updates'
    $listRead = $null -ne $facts -and $facts.Evidence -eq 'Read'
    $offeredIds = @{}
    $offeredTitles = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::Ordinal)
    if ($listRead) { foreach ($update in $facts.Offered) { if ($update.UpdateId) { $offeredIds[[string]$update.UpdateId] = $true }; if ($update.Title) { $null = $offeredTitles.Add($update.Title) } } }
    $drivers = @{}
    # Assigned first: Get-ITPropertyValue returns an array as one object.
    $installed = Get-ITPropertyValue $Context 'Drivers'
    foreach ($driver in $installed) { if ($null -ne $driver) { $drivers["$($driver.Provider)|$($driver.Class)|$($driver.Version)"] = $true } }
    $wait = [int](Get-ITPropertyValue $Context.Knowledge.Limits 'updateNotTriedDays')
    if ($wait -le 0) { $wait = 30 }

    $entries = @(foreach ($instance in $Instances) {
            if ($null -eq $instance) { continue }
            $kind = Get-ITUpdateKind -Title $instance.Label
            $instance.Extra['Type'] = $kind.Type
            $success = $null
            $tried = $null
            foreach ($attempt in $instance.Attempts) {
                foreach ($item in $attempt.Items) {
                    if ($item.M.PatternId -ne 'wu.sys' -or $null -eq $item.M.TimeUtc) { continue }
                    if ($null -eq $tried -or $item.M.TimeUtc -gt $tried) { $tried = $item.M.TimeUtc }
                    if ([string]$item.M.Captures['eventId'] -eq '19' -and ($null -eq $success -or $item.M.TimeUtc -gt $success.TimeUtc)) { $success = $item.M }
                }
            }
            $failed = $null
            if ($instance.Outcome -eq 'Failed' -and $null -ne $instance.Deciding.FailingStep) { $failed = $instance.Deciding.FailingStep.LastUtc }
            # A version in a title that is no version (a part too large for a number) is not ordered: the update then
            # belongs to no series, and Limits says so. A cast would throw and leave every update without a standing.
            $order = $null
            if ($kind.Series -and -not [version]::TryParse([string]$kind.Version, [ref] $order)) {
                $Context.Limits.Add("The version '$(Format-ITFoundValue $kind.Version)' in the title of the update '$(Format-ITFoundValue $instance.Label)' could not be read as a version, so the update is not compared with other versions of it.")
                $kind.Series = $null
                $kind.Build = $null
                $order = $null
            }
            [pscustomobject]@{ Instance = $instance; Kind = $kind; Success = $success; TriedUtc = $tried; FailedUtc = $failed; Order = $order; Rule = $null }
        })
    $setStanding = { param($Entry, [string] $Rule, [string] $State, [string] $Label, [string] $Why) $Entry.Rule = $Rule; $Entry.Instance.Extra['Standing'] = [pscustomobject]@{ State = $State; Label = $Label; Why = $Why; ReplacedBy = $null } }

    # A cumulative update that was recorded as installed, but whose build Windows does not have.
    $current = $null
    if ($null -ne $facts -and $facts.Build -and -not [version]::TryParse([string]$facts.Build, [ref] $current)) {
        $Context.Limits.Add("The build of Windows '$(Format-ITFoundValue $facts.Build)' could not be read as a version, so whether a cumulative update that was recorded as installed is in place was not checked.")
        $current = $null
    }
    if ($null -ne $current) {
        $highest = $null
        foreach ($entry in $entries) {
            if (-not $entry.Kind.Build -or $null -eq $entry.Success -or $entry.Order.Major -ne $current.Major) { continue }
            if ($null -eq $highest -or $entry.Order -gt $highest.Order) { $highest = $entry }
        }
        if ($null -ne $highest -and $highest.Order -gt $current) {
            $boot = $null
            foreach ($match in (Get-ITPatternMatchList -Index $Context.Index -PatternId 'sys.boot')) { if ($null -eq $boot -and $null -ne $match.TimeUtc -and $match.TimeUtc -gt $highest.Success.TimeUtc) { $boot = $match } }
            if ($null -ne $boot) {
                $highest.Instance.Extra['NotKept'] = [pscustomobject]@{ Success = $highest.Success; Boot = $boot; Build = $facts.Build; Expected = $highest.Kind.Build }
                & $setStanding $highest 'notKept' 'stillPresent' 'Success did not last' "Windows Update recorded a success on $(& $day $highest.Success.TimeUtc). Windows has started since then, and its build is $($facts.Build), not $($highest.Kind.Build)."
            }
        }
    }

    foreach ($entry in $entries) {
        if ($null -eq $entry.FailedUtc -or $null -ne $entry.Rule) { continue }
        $instance = $entry.Instance
        $kind = $entry.Kind
        $last = & $day $entry.FailedUtc
        $newer = $null
        if ($kind.Series) {
            foreach ($other in $entries) {
                if ($other.Kind.Series -ne $kind.Series -or $other.Order -le $entry.Order -or $null -eq $other.Success -or $other.Success.TimeUtc -le $entry.FailedUtc) { continue }
                # A success that did not last installed nothing.
                if ($null -ne $other.Instance.Extra['NotKept']) { continue }
                if ($null -eq $newer -or $other.Order -gt $newer.Order) { $newer = $other }
            }
        }
        $newerText = $(if ($null -ne $newer) { "$(if ($kind.Build) { $newer.Kind.ShortName } else { "Version $($newer.Kind.Version)" }) was installed on $(& $day $newer.Success.TimeUtc)." })
        if ($listRead -and $kind.Type -ne 'Store app') {
            $listed = $offeredTitles.Contains($instance.Label)
            foreach ($id in $instance.Extra['UpdateIds']) { if ($offeredIds.ContainsKey([string]$id)) { $listed = $true } }
            $scan = $(if ($facts.LastScanUtc) { " (last scan $($facts.LastScanUtc.ToString('d MMM yyyy, HH:mm', $culture)) UTC)" })
            if ($listed) { & $setStanding $entry 'offered' 'stillPresent' 'Still offered' "Windows still offers this update$scan. It last failed on $last."; continue }
            if ($facts.LastScanUtc -and $facts.LastScanUtc -gt $entry.TriedUtc) {
                $more = $newerText
                if (-not $more -and $kind.Type -eq 'Driver' -and $drivers.ContainsKey("$($kind.Provider)|$($kind.Class)|$($kind.Version)")) { $more = 'This version is in the installed driver list.' }
                & $setStanding $entry 'notOffered' 'earlier' 'No longer offered' "Windows no longer offers this update$scan. It last failed on $last.$(if ($more) { " $more" })"
                continue
            }
        }
        if ($null -ne $newer) { & $setStanding $entry 'newerInstalled' 'earlier' 'Newer version installed' "$newerText This version last failed on $last."; continue }
        # An attempt that started after the failure, without an end, is a try too.
        if ($null -ne $Context.EvidenceEndUtc -and $entry.TriedUtc -le $entry.FailedUtc -and ($Context.EvidenceEndUtc - $entry.FailedUtc).TotalDays -ge $wait) {
            $since = @($entries | Where-Object { $_.Kind.Type -eq $kind.Type -and $null -ne $_.Success -and $_.Success.TimeUtc -gt $entry.FailedUtc -and $_.Instance.Key -ne $instance.Key }).Count
            if ($since -gt 0) {
                $noun = $(switch ($kind.Type) { 'Driver' { 'driver update' } 'Store app' { 'Store app update' } default { 'Windows update' } })
                & $setStanding $entry 'notTried' 'earlier' "Not tried since $last" "This update last failed on $last and Windows has not tried it again. $since other $noun$(if ($since -eq 1) { ' has' } else { 's have' }) installed since."
            }
        }
    }

    # Versions of one series that all fail are one issue, under the newest.
    foreach ($entry in $entries) {
        if ($null -eq $entry.FailedUtc -or -not $entry.Kind.Series -or $entry.Rule -in 'notKept', 'offered', 'newerInstalled') { continue }
        $newest = $null
        foreach ($other in $entries) {
            if ($other.Kind.Series -ne $entry.Kind.Series -or $other.Order -le $entry.Order -or $null -eq $other.FailedUtc -or $other.FailedUtc -le $entry.FailedUtc -or $other.Rule -eq 'notKept') { continue }
            $standing = $other.Instance.Extra['Standing']
            if ($null -ne $standing -and $standing.State -ne 'stillPresent') { continue }
            if ($null -eq $newest -or $other.Order -gt $newest.Order) { $newest = $other }
        }
        if ($null -eq $newest) { continue }
        $last = & $day $entry.FailedUtc
        if ($entry.Rule -eq 'notOffered') { $entry.Instance.Extra['Standing'].Why += " The newer $($newest.Kind.ShortName) fails too and is an open issue." }
        else { & $setStanding $entry 'newerFails' 'earlier' 'Newer version also fails' "The newer $($newest.Kind.ShortName) fails too and is an open issue. This version last failed on $last." }
        $entry.Instance.Extra['Standing'].ReplacedBy = $newest.Instance.Key
        if ($null -eq $newest.Instance.Extra['EarlierVersions']) { $newest.Instance.Extra['EarlierVersions'] = [System.Collections.Generic.List[object]]::new() }
        $newest.Instance.Extra['EarlierVersions'].Add([pscustomobject]@{ Name = $entry.Kind.ShortName; LastFailedUtc = $entry.FailedUtc })
    }
}
