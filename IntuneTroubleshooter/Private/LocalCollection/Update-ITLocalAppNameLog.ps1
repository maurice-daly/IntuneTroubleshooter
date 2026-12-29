function Test-ITAppPolicyListFile {
    <#
    .SYNOPSIS
        The files, of those given, that hold an app policy list with at least one app: the record the Intune Management
        Extension writes as 'Get policies = [{...' and where the analysis reads app names (Get-ITAppNameIndex).
    .DESCRIPTION
        An empty list ('Get policies = []', a request for the apps made available to the user) names no app, so it does
        not count. Files are opened with sharing, so a log the agent is writing is still read. A file that cannot be read
        does not count, and is named with the reason in -Unread, for the caller to record.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowEmptyCollection()][string[]] $Path, [System.Collections.Generic.List[string]] $Unread)
    foreach ($file in $Path) {
        try {
            $stream = New-Object System.IO.FileStream($file, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, ([System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete))
            try {
                $reader = New-Object System.IO.StreamReader($stream, $true)
                $text = $reader.ReadToEnd()
            }
            finally { $stream.Dispose() }
            if ($text.IndexOf('Get policies = [{', [System.StringComparison]::Ordinal) -ge 0) { $file }
        }
        catch {
            $failure = "'$([System.IO.Path]::GetFileName($file))' ($(Format-ITFoundValue $_.Exception.GetBaseException().Message 300))"
            if ($null -ne $Unread -and -not $Unread.Contains($failure)) { $Unread.Add($failure) }
            Write-Verbose "$failure could not be read for an app policy list."
        }
    }
}

function Get-ITImeService {
    <#
    .SYNOPSIS
        The Intune Management Extension service of this device, or nothing when it has none.
    #>
    [CmdletBinding()]
    param()
    # Expected, and not a failure: a device without the agent has no such service, and the error Get-Service writes for
    # that is not shown. -ErrorAction SilentlyContinue quiets only errors that do not end the command; an exception still
    # reaches the caller, and New-IntuneDiagnosticPackage records it with the app names.
    Get-Service -Name 'IntuneManagementExtension' -ErrorAction SilentlyContinue
}

function Restart-ITImeService {
    <#
    .SYNOPSIS
        Restarts the Intune Management Extension service, which makes it check in and log its app policy list.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'New-IntuneDiagnosticPackage asks ShouldProcess before it collects, and says in its introduction that it restarts the agent.')]
    [CmdletBinding()]
    param()
    Restart-Service -Name 'IntuneManagementExtension' -ErrorAction Stop
}

function Update-ITLocalAppNameLog {
    <#
    .SYNOPSIS
        Makes sure the collected IME logs hold an app policy list, so the report can name the apps: when they hold none,
        restarts the Intune Management Extension, waits for it to log its list, and copies the AppWorkload logs again.
    .DESCRIPTION
        The agent writes the name of every Win32 and Store app only in the list it logs when it checks in for its app
        policies. The list can be many megabytes (12.9 MB for 293 apps on one device, 21 December 2026), so the log rolls
        over soon after it is written, and the agent keeps the current log and two older ones: on that device the list
        was gone from its logs the same morning, and the report showed every app by its ID. Restarting the service makes
        it check in again and log the list; on that device it was there within three minutes.

        Called after the IME logs item (64) has copied the logs, so the restart and the roll-over it causes cannot take
        away history the package does not hold yet. Steps:
        1. The AppWorkload logs in the package hold a list: nothing to do (AlreadyPresent).
        2. -Skip (-SkipAppNameRefresh), no IME service (NoIme), or a session that is not elevated, which may not restart
           it (NotRefreshed): nothing changes, and the reason says why the apps may show by ID.
        3. The service is restarted. The check-in that follows is the agent's own: it also evaluates the apps assigned to
           the device, as at its hourly check-in or after a restart of Windows, so it can install or retry a required app.
        4. The live AppWorkload logs are watched for a list, at most TimeoutSeconds. None: NotRefreshed, and the package
           keeps the logs it had.
        5. Every live AppWorkload log is copied into a new folder of the run, with Copy-ITLocalFileSet (no links followed),
           and put in the package in place of the copy with the same name. A log the roll-over removed from the device
           stays in the package as it was copied. So every record is in exactly one file: the package's current log
           becomes the live one, and the records of the old copy are in the rolled-over file that took its place. When
           not every log could be copied, the package keeps the logs it had (NotRefreshed).
    .PARAMETER LogFolder
        The package's folder of the IME logs item.
    .PARAMETER LiveFolder
        The IME's own log folder on this device.
    .OUTPUTS
        An ordered dictionary for collection.json: state (AlreadyPresent, Refreshed, NotRefreshed, Skipped, NoIme or
        NoLogs), restartedUtc, listSeconds (from the restart to the list), files (the files put in the package) and
        reason.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'New-IntuneDiagnosticPackage asks ShouldProcess before it collects.')]
    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param(
        [AllowEmptyString()][string] $LogFolder,
        [Parameter(Mandatory)][string] $LiveFolder,
        [Parameter(Mandatory)][string] $Root,
        [Parameter(Mandatory)][string] $WorkPath,
        [bool] $Elevated,
        [switch] $Skip,
        [ValidateRange(1, 3600)][int] $TimeoutSeconds = 300,
        [ValidateRange(0, 60)][int] $PollSeconds = 5
    )
    $state = [ordered]@{ state = $null; restartedUtc = $null; listSeconds = $null; files = @(); reason = $null }
    $stamp = { param([datetime] $Time) $Time.ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'", [cultureinfo]::InvariantCulture) }

    if (-not $LogFolder -or -not [System.IO.Directory]::Exists($LogFolder)) {
        $state.state = 'NoLogs'
        $state.reason = 'The IME logs were not collected, so there is nothing to read app names from.'
        Write-ITStatus "  App names: $($state.reason)" -Kind Warning
        return $state
    }
    # Without -ErrorAction Stop a folder that cannot be listed read as one with no logs, and so with no app list, and the
    # agent was restarted for a reason that was never shown.
    try { $collected = @(Get-ChildItem -LiteralPath $LogFolder -Filter 'appworkload*.log' -File -ErrorAction Stop | ForEach-Object { $_.FullName }) }
    catch {
        $state.state = 'NotRefreshed'
        $state.reason = "The collected IME logs could not be listed, so whether they hold the app list is not known, the Intune Management Extension was not restarted, and the apps may show by ID: $(Format-ITFoundValue $_.Exception.GetBaseException().Message 300)"
        Write-ITStatus "  App names: $($state.reason)" -Kind Failure
        return $state
    }
    $unread = New-Object 'System.Collections.Generic.List[string]'
    $withList = @(Test-ITAppPolicyListFile -Path $collected -Unread $unread)
    if ($withList.Count) {
        $state.state = 'AlreadyPresent'
        $state.reason = "The collected logs hold the app list ($((@($withList | ForEach-Object { Split-Path $_ -Leaf })) -join ', '))."
        Write-ITStatus "  App names: the collected IME logs hold the app list, so no restart is needed." -Kind Success
        return $state
    }
    # A collected log that could not be read may hold the list: every reason below says so, so it is never taken for a
    # log without one.
    $unreadNote = $(if ($unread.Count) { " Not read for the app list, so whether it was already there is not known: $($unread -join ', ')." } else { '' })
    Write-ITStatus "  App names: the collected IME logs hold no app list (it is logged at a check-in and rolls out of the logs soon after), so the apps would show by ID.$unreadNote" -Kind Warning
    if ($Skip) {
        $state.state = 'Skipped'
        $state.reason = 'The IME was not restarted (-SkipAppNameRefresh), so the apps show by ID.' + $unreadNote
        Write-ITStatus "  App names: $($state.reason)" -Kind Warning
        return $state
    }
    if ($null -eq (Get-ITImeService)) {
        $state.state = 'NoIme'
        $state.reason = 'This device has no Intune Management Extension service, so it cannot be asked for the app list.' + $unreadNote
        Write-ITStatus "  App names: $($state.reason)" -Kind Warning
        return $state
    }
    if (-not $Elevated) {
        $state.state = 'NotRefreshed'
        $state.reason = 'Restarting the Intune Management Extension needs an elevated session (Run as administrator), so the apps show by ID.' + $unreadNote
        Write-ITStatus "  App names: $($state.reason)" -Kind Warning
        return $state
    }

    Write-ITStatus "  App names: restarting the Intune Management Extension, so it checks in and logs the app list (waiting at most $TimeoutSeconds s; -SkipAppNameRefresh leaves it alone)."
    $restarted = [datetime]::UtcNow
    try { Restart-ITImeService }
    catch {
        $state.state = 'NotRefreshed'
        $state.reason = "The Intune Management Extension could not be restarted: $(Format-ITFoundValue $_.Exception.GetBaseException().Message 300)$unreadNote"
        Write-ITStatus "  App names: $($state.reason)" -Kind Failure
        return $state
    }
    $state.restartedUtc = & $stamp $restarted
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $nextNote = 30
    $found = @()
    $liveUnread = New-Object 'System.Collections.Generic.List[string]'
    $listFailure = $null
    while ($true) {
        # Only logs written since the restart can hold the new list; the older ones were read above, or rolled out.
        # Expected while waiting, and not a failure: the agent rolls its logs over as it writes the list, so a look can
        # miss a file or find one it cannot open yet, and the next look tries again. What the last look could not list
        # or read is kept, and goes into the reason when no list comes in time.
        $liveUnread.Clear()
        $fresh = @(Get-ChildItem -LiteralPath $LiveFolder -Filter 'AppWorkload*.log' -File -ErrorAction SilentlyContinue -ErrorVariable listFailure | Where-Object { $_.LastWriteTimeUtc -ge $restarted.AddSeconds(-2) } | ForEach-Object { $_.FullName })
        $found = @(Test-ITAppPolicyListFile -Path $fresh -Unread $liveUnread)
        if ($found.Count -or $clock.Elapsed.TotalSeconds -ge $TimeoutSeconds) { break }
        if ($clock.Elapsed.TotalSeconds -ge $nextNote) {
            Write-ITStatus "  App names: waiting for the app list ($([int]$clock.Elapsed.TotalSeconds) of at most $TimeoutSeconds s)."
            $nextNote += 30
        }
        Start-Sleep -Seconds $PollSeconds
    }
    if (-not $found.Count) {
        $state.state = 'NotRefreshed'
        $state.reason = "The Intune Management Extension was restarted, but logged no app list within $TimeoutSeconds s, so the apps show by ID. It may still log one at its next check-in."
        if (@($listFailure).Count) { $state.reason += " Its log folder could not be listed at the last look: $(Format-ITFoundValue ([string]@($listFailure)[0]) 300)" }
        if ($liveUnread.Count) { $state.reason += " Not read at the last look: $($liveUnread -join ', ')." }
        $state.reason += $unreadNote
        Write-ITStatus "  App names: $($state.reason)" -Kind Warning
        return $state
    }
    $state.listSeconds = [Math]::Round($clock.Elapsed.TotalSeconds, 1)
    Write-ITStatus "  App names: the app list was logged $(Format-ITStatusSeconds $clock.ElapsedMilliseconds) after the restart; copying the AppWorkload logs again."

    # Copied into a new folder first, so the package changes only when every log was copied.
    $staging = Join-Path $WorkPath 'appnames'
    # A log that is replaced is moved here first, not deleted, and put back when the new one cannot take its place.
    $replaced = Join-Path $WorkPath 'appnames-replaced'
    $names = New-Object 'System.Collections.Generic.List[string]'
    try {
        $copy = Copy-ITLocalFileSet -Pattern (Join-Path $LiveFolder 'AppWorkload*.log') -Destination $staging -Root $Root -TimeoutSeconds 120
        if ($copy.Copied -lt 1 -or $copy.Copied -ne $copy.Found) { throw "$($copy.Copied) of $($copy.Found) AppWorkload log(s) were copied. $($copy.Problems)".Trim() }
        $null = [System.IO.Directory]::CreateDirectory($replaced)
        foreach ($file in @(Get-ChildItem -LiteralPath $staging -File -ErrorAction Stop)) {
            $target = Join-Path $LogFolder $file.Name
            $before = Join-Path $replaced $file.Name
            if ([System.IO.File]::Exists($target)) { [System.IO.File]::Move($target, $before) }
            try { [System.IO.File]::Move($file.FullName, $target) }
            catch {
                $failure = $_.Exception.GetBaseException().Message
                if ([System.IO.File]::Exists($before) -and -not [System.IO.File]::Exists($target)) {
                    try { [System.IO.File]::Move($before, $target) }
                    catch { $failure = "$failure The log '$($file.Name)' that was there could not be put back either: $($_.Exception.GetBaseException().Message)" }
                }
                throw $failure
            }
            $names.Add($file.Name)
        }
        $state.state = 'Refreshed'
        $state.files = $names.ToArray()
        $state.reason = "The Intune Management Extension was restarted and logged the app list after $($state.listSeconds) s; $($names.Count) AppWorkload log(s) were copied again."
        Write-ITStatus "  App names: the package now holds the app list ($($names -join ', '))." -Kind Success
    }
    catch {
        $state.state = 'NotRefreshed'
        $kept = $(if ($names.Count) { "only $($names.Count) of them were replaced ($($names -join ', ')) and some apps may show by ID" } else { 'the package keeps the logs it had and the apps show by ID' })
        $state.reason = "The app list was logged, but the AppWorkload logs could not be copied again, so ${kept}: $(Format-ITFoundValue $_.Exception.GetBaseException().Message 300)$unreadNote"
        Write-ITStatus "  App names: $($state.reason)" -Kind Failure
    }
    $state
}
