function Get-ITLocalScheduledTask {
    <#
    .SYNOPSIS
        The scheduled tasks in one folder of the task library, with when each last ran and with what result. Kept apart so
        tests replace it: tests never query the real system.
    .DESCRIPTION
        Read only (Get-ScheduledTask and Get-ScheduledTaskInfo); no task is started, stopped or changed. A folder that does
        not exist, or holds no task this session may see, gives nothing.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param([Parameter(Mandatory)][ValidatePattern('^\\[^*?]+\\$')][string] $TaskPath)
    $tasks = @(Get-ScheduledTask -TaskPath $TaskPath -ErrorAction SilentlyContinue)
    , [object[]]@(foreach ($task in $tasks) {
            $info = $null
            $failure = $null
            try { $info = Get-ScheduledTaskInfo -InputObject $task -ErrorAction Stop } catch { $failure = $_.Exception.GetBaseException().Message }
            [pscustomobject]@{
                TaskPath       = [string]$task.TaskPath
                TaskName       = [string]$task.TaskName
                State          = [string]$task.State
                LastRunTime    = $(if ($info) { $info.LastRunTime })
                LastTaskResult = $(if ($info) { $info.LastTaskResult })
                NextRunTime    = $(if ($info) { $info.NextRunTime })
                MissedRuns     = $(if ($info) { $info.NumberOfMissedRuns })
                Error          = $failure
            }
        })
}

function Read-ITLocalLogTail {
    <#
    .SYNOPSIS
        The last -MaxBytes bytes of a text log, from the start of a line, read with sharing allowed so the program that
        writes it is not disturbed. Kept apart so tests replace it.
    .OUTPUTS
        Nothing when the file does not exist; else an object with Bytes, Length (of the whole file), LastWriteUtc and
        Truncated. A path with a link in it (Test-ITReparsePath) is refused.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string] $Path, [ValidateRange(1024, 67108864)][int] $MaxBytes = 2097152)
    if (-not [System.IO.File]::Exists($Path)) { return }
    $link = Test-ITReparsePath -Path $Path
    if ($link) { throw "'$link' is a link, so the file is not read." }
    $share = [System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete
    $stream = New-Object System.IO.FileStream($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, $share)
    try {
        $length = $stream.Length
        $take = [int][Math]::Min([long]$MaxBytes, $length)
        $null = $stream.Seek($length - $take, [System.IO.SeekOrigin]::Begin)
        $bytes = New-Object byte[] $take
        $done = 0
        while ($done -lt $take) {
            $got = $stream.Read($bytes, $done, $take - $done)
            if ($got -le 0) { break }
            $done += $got
        }
        # A file cut short while it was read. With nothing read, 0..-1 would take the first and the last byte.
        if ($done -lt $take) { if ($done -gt 0) { $bytes = [byte[]]$bytes[0..($done - 1)] } else { $bytes = New-Object byte[] 0 } }
        $truncated = $take -lt $length
        if ($truncated) {
            # From the start of a line: drop what is before the first line feed.
            $feed = [Array]::IndexOf($bytes, [byte]10)
            if ($feed -ge 0 -and $feed + 1 -lt $bytes.Length) { $bytes = [byte[]]$bytes[($feed + 1)..($bytes.Length - 1)] }
        }
        [pscustomobject]@{ Bytes = $bytes; Length = $length; LastWriteUtc = [System.IO.File]::GetLastWriteTimeUtc($Path); Truncated = $truncated }
    }
    finally { $stream.Dispose() }
}

function Get-ITLocalTaskPart {
    <#
    .SYNOPSIS
        The scheduled tasks of some folders, as the part a record of a local collection holds: error and items, each with path,
        name, state, lastRunUtc, lastResult, nextRunUtc, missedRuns and error. A failure is the part's error and is added to
        -Errors as 'tasks'; it is never thrown.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string[]] $TaskPath, [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[object]] $Errors)
    # 'else { $null }', here and below: without it Windows PowerShell 5.1 writes a value that is not there as {} and not as null.
    $utc = { param($Value) if ($Value -is [datetime] -and $Value.Year -gt 1999) { $Value.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [cultureinfo]::InvariantCulture) } else { $null } }
    $tasks = [ordered]@{ error = $null; items = @() }
    try {
        $rows = New-Object 'System.Collections.Generic.List[object]'
        foreach ($folder in $TaskPath) {
            # Assigned first: the function returns its array as one object.
            $listed = Get-ITLocalScheduledTask -TaskPath $folder
            foreach ($task in $listed) {
                if ($null -eq $task) { continue }
                $result = Get-ITPropertyValue $task 'LastTaskResult'
                $missed = Get-ITPropertyValue $task 'MissedRuns'
                $rows.Add([pscustomobject][ordered]@{
                        path        = Format-ITFoundValue (Get-ITPropertyValue $task 'TaskPath') 300
                        name        = Format-ITFoundValue (Get-ITPropertyValue $task 'TaskName') 300
                        state       = Format-ITFoundValue (Get-ITPropertyValue $task 'State') 40
                        lastRunUtc  = & $utc (Get-ITPropertyValue $task 'LastRunTime')
                        lastResult  = $(if ($null -ne $result) { [long]$result -band 0xFFFFFFFFL } else { $null })
                        nextRunUtc  = & $utc (Get-ITPropertyValue $task 'NextRunTime')
                        missedRuns  = $(if ($null -ne $missed) { [long]$missed } else { $null })
                        error       = $(if (Get-ITPropertyValue $task 'Error') { Format-ITFoundValue (Get-ITPropertyValue $task 'Error') 300 } else { $null })
                    })
            }
        }
        $tasks.items = @($rows | Sort-Object -Property path, name)
    }
    catch {
        $tasks.error = Format-ITFoundValue $_.Exception.GetBaseException().Message 500
        $Errors.Add([pscustomobject]@{ part = 'tasks'; message = $tasks.error })
    }
    $tasks
}

function Get-ITLocalHybridJoin {
    <#
    .SYNOPSIS
        Reads what a Microsoft Entra hybrid join leaves on the device, for IntuneTroubleshooter-LocalCollection/
        hybrid-join.json, and the domain join log for netsetup.log beside it.
    .DESCRIPTION
        Intune's list holds dsregcmd /status and the event logs, which say how a hybrid join ended. It does not hold the
        domain join log, the settings that steer the join, or whether its task ran. This reads them (read only,
        in-process; no program is started and nothing is sent):

        - computer: whether the device is in a domain, the domain's name and the domain role (Win32_ComputerSystem).
        - registry: three keys of HKLM, values only.
          SOFTWARE\Microsoft\Windows\CurrentVersion\CDJ\AAD: the tenant (TenantId, TenantName) set on the device in place
          of the service connection point in Active Directory, as Microsoft documents for a targeted deployment.
          SOFTWARE\Policies\Microsoft\Windows\WorkplaceJoin: the policy on device registration (BlockAADWorkplaceJoin
          is documented; the other values of the key are kept as they are).
          SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\MDM: the Group Policy "Enable automatic MDM enrollment using
          default Microsoft Entra credentials". The policy is documented; that it is stored in this key is not on the
          page read, so the analysis must treat the key as unverified.
        - tenantInfo: the tenants under HKLM\SYSTEM\CurrentControlSet\Control\CloudDomainJoin\TenantInfo: the ID of each, which
          is the name of its key, and its two sign-in addresses (AuthCodeUrl, AccessTokenUrl). Microsoft names what an earlier
          tenant leaves there as a cause of enrollment error 0x8018002b. Nothing else of these keys is kept.
        - tasks: the tasks in \Microsoft\Windows\Workplace Join\ (Automatic-Device-Join starts the hybrid join) and in
          \Microsoft\Windows\EnterpriseMgmt\ itself (the task the policy above creates to enroll in MDM), each with its
          state, when it last ran and the result. A session that is not elevated may not see them all.
        - netSetup: %windir%\debug\NetSetup.log, the log of the domain join. Its last 2 MB, from the start of a line, are
          returned as Log for the caller to write as netsetup.log; the record says how much of the file that is.

        NetSetup.log names the domain, its domain controllers, the computer account and the account that joined it
        (ADR-0013). No password is in it: Windows does not log one.

        References:
        https://learn.microsoft.com/entra/identity/devices/troubleshoot-hybrid-join-windows-current
        https://learn.microsoft.com/entra/identity/devices/hybrid-join-control
        https://learn.microsoft.com/entra/identity/devices/hybrid-join-plan
        https://learn.microsoft.com/windows/client-management/enroll-a-windows-10-device-automatically-using-group-policy
        https://learn.microsoft.com/troubleshoot/windows-server/active-directory/domain-join-networking-errors
        https://learn.microsoft.com/troubleshoot/mem/intune/device-enrollment/windows10-enroll-error-80180002b
    .OUTPUTS
        An object with Document (the ordered dictionary to write as hybrid-join.json), Log (the bytes for netsetup.log, or
        nothing), Errors (part, message) and Summary.
    #>
    [CmdletBinding()]
    param(
        [string] $LogPath = (Join-Path ([Environment]::GetFolderPath('Windows')) 'debug\NetSetup.log'),
        [ValidateRange(1, 600)][int] $TimeoutSeconds = 30
    )
    $watch = [System.Diagnostics.Stopwatch]::StartNew()
    $culture = [cultureinfo]::InvariantCulture
    $captured = [datetime]::UtcNow
    $errors = New-Object 'System.Collections.Generic.List[object]'
    # 'else { $null }', here and below: without it Windows PowerShell 5.1 writes a value that is not there as {} and not as null.
    $utc = { param($Value) if ($Value -is [datetime] -and $Value.Year -gt 1999) { $Value.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", $culture) } else { $null } }
    $fail = { param([string] $Part, $Record, $Failure) $Record.error = Format-ITFoundValue $Failure.Exception.GetBaseException().Message 500; $errors.Add([pscustomobject]@{ part = $Part; message = $Record.error }) }

    $computer = [ordered]@{ error = $null; partOfDomain = $null; domain = $null; domainRole = $null }
    try {
        # Assigned first: the function returns its array as one object.
        $found = Get-ITLocalCimInstance -ClassName 'Win32_ComputerSystem' -Property 'PartOfDomain', 'Domain', 'DomainRole' -TimeoutSeconds $TimeoutSeconds
        $system = @($found | Where-Object { $null -ne $_ }) | Select-Object -First 1
        if ($null -eq $system) { throw 'Windows returned no computer system.' }
        $member = Get-ITPropertyValue $system 'PartOfDomain'
        if ($null -ne $member) { $computer.partOfDomain = [bool]$member }
        $computer.domain = Format-ITFoundValue (Get-ITPropertyValue $system 'Domain') 255
        $role = Get-ITPropertyValue $system 'DomainRole'
        if ($null -ne $role) { $computer.domainRole = [long]$role }
    }
    catch { . $fail 'computer' $computer $_ }

    $registry = @(
        Get-ITLocalRegistryPart -SubKey 'SOFTWARE\Microsoft\Windows\CurrentVersion\CDJ\AAD' -Errors $errors
        Get-ITLocalRegistryPart -SubKey 'SOFTWARE\Policies\Microsoft\Windows\WorkplaceJoin' -Errors $errors
        Get-ITLocalRegistryPart -SubKey 'SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\MDM' -Errors $errors
    )

    $tenantInfo = Select-ITLocalRegistryValue -Part (Get-ITLocalRegistryPart -SubKey 'SYSTEM\CurrentControlSet\Control\CloudDomainJoin\TenantInfo' -Depth 1 -Errors $errors) -Name 'AuthCodeUrl', 'AccessTokenUrl'

    $tasks = Get-ITLocalTaskPart -TaskPath '\Microsoft\Windows\Workplace Join\', '\Microsoft\Windows\EnterpriseMgmt\' -Errors $errors

    $log = $null
    $netSetup = [ordered]@{ error = $null; present = $null; file = $null; length = $null; lastWriteUtc = $null; copiedBytes = 0; truncated = $false }
    try {
        $tail = Read-ITLocalLogTail -Path $LogPath
        $netSetup.present = ($null -ne $tail)
        if ($null -ne $tail) {
            $log = [byte[]]$tail.Bytes
            $netSetup.file = 'netsetup.log'
            $netSetup.length = [long]$tail.Length
            $netSetup.lastWriteUtc = & $utc $tail.LastWriteUtc
            $netSetup.copiedBytes = $log.Length
            $netSetup.truncated = [bool]$tail.Truncated
        }
    }
    catch { $log = $null; . $fail 'netSetup' $netSetup $_ }

    $document = [ordered]@{
        schemaVersion = 1
        capturedUtc   = $captured.ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'", $culture)
        trigger       = 'Local'
        durationMs    = $watch.ElapsedMilliseconds
        computer      = $computer
        registry      = $registry
        tenantInfo    = $tenantInfo
        tasks         = $tasks
        netSetup      = $netSetup
    }
    $summary = 'Hybrid join: ' + $(if ($null -ne $computer.error) { 'the domain state was not read' } elseif ($computer.partOfDomain) { 'in a domain' } else { 'not in a domain' }) +
        ", $(@($registry | Where-Object { $_.present }).Count) of $($registry.Count) policy keys set, $(@($tasks.items).Count) task$(if (@($tasks.items).Count -ne 1) { 's' }), " +
        $(if ($null -ne $netSetup.error) { 'NetSetup.log not read' } elseif ($netSetup.present) { "NetSetup.log copied ($($netSetup.copiedBytes) of $($netSetup.length) bytes)" } else { 'no NetSetup.log' }) + '.'
    if ($errors.Count) { $summary += ' Not read: ' + (@($errors | ForEach-Object { "$($_.part) ($($_.message))" }) -join '; ') + '.' }
    [pscustomobject]@{ Document = $document; Log = $log; Errors = $errors.ToArray(); Summary = $summary }
}
