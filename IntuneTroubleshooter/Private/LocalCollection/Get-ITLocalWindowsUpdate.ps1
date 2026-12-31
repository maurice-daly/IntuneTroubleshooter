function Get-ITLocalWindowsUpdate {
    <#
    .SYNOPSIS
        Reads which updates Windows offers this device now, for IntuneTroubleshooter-LocalCollection/windows-update.json.
    .DESCRIPTION
        The event log says which updates failed, not whether Windows still wants them. This reads the answer Windows itself
        keeps, with the Windows Update Agent on the device:

        - offered: the updates of the last scan that are not installed and not hidden, with title, update ID, revision and
          type. The search is offline (IUpdateSearcher.Online is false): it reads the result of the last scan. Nothing is
          sent, downloaded or installed. An update that a newer one replaced is not offered.
        - scan: when Windows last scanned successfully (IAutomaticUpdatesResults.LastSearchSuccessDate, documented as UTC).
        - build: the build of Windows with its revision, from CurrentBuild and UBR under
          HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion.

        - policy: where Windows takes its updates from. HKLM\SOFTWARE\Microsoft\WindowsUpdate\UpdatePolicy\PolicyState holds what
          Windows decided from all policies, and HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate with its subkey AU what
          Group Policy or Configuration Manager set. Only the values named in the code are kept.

        No update history is read, and of an update server only whether one is set, never its name. Asking the Windows Update Agent can start the Windows Update
        service, as Settings does. It answers within a few seconds, to a session without elevation too; it is given
        -Seconds, and a read that takes longer is left and noted.

        References:
        https://learn.microsoft.com/windows/win32/api/wuapi/nf-wuapi-iupdatesearcher-search
        https://learn.microsoft.com/windows/win32/api/wuapi/nf-wuapi-iautomaticupdatesresults-get_lastsearchsuccessdate
        https://learn.microsoft.com/intune/configmgr/sum/deploy-use/integrate-windows-update-client-policies
    .PARAMETER Seconds
        How long the Windows Update Agent may take.
    .PARAMETER AgentReader
        What asks the Windows Update Agent; replaced in the tests. It gets a synchronized hashtable to fill: Items,
        ResultCode, OfferedError, LastSuccessUtc and ScanError.
    .PARAMETER BuildReader
        What reads the build; replaced in the tests. It returns the CurrentBuild and the UBR.
    .OUTPUTS
        An object with Document (the ordered dictionary to write as windows-update.json), Errors (part, message) and
        Summary.
    #>
    [CmdletBinding()]
    param(
        [ValidateRange(1, 600)][int] $Seconds = 60,
        [scriptblock] $AgentReader = $script:ITUpdateAgentReader,
        [scriptblock] $BuildReader = $script:ITWindowsBuildReader
    )
    $watch = [System.Diagnostics.Stopwatch]::StartNew()
    $culture = [cultureinfo]::InvariantCulture
    $captured = [datetime]::UtcNow
    $errors = New-Object 'System.Collections.Generic.List[object]'
    $most = 500
    $utcText = { param([datetime] $Time) $Time.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", $culture) }

    # In a runspace of its own, so an agent that does not answer cannot hold the collection.
    $read = [hashtable]::Synchronized(@{})
    $late = "The Windows Update Agent did not answer within $Seconds seconds."
    $failure = $null
    $shell = [PowerShell]::Create()
    try {
        $null = $shell.AddScript($AgentReader.ToString()).AddArgument($read)
        $run = $shell.BeginInvoke()
        if ($run.AsyncWaitHandle.WaitOne($Seconds * 1000)) {
            try { $null = $shell.EndInvoke($run) } catch { $failure = Format-ITFoundValue $_.Exception.GetBaseException().Message 300 }
            $shell.Dispose()
        }
        else { $failure = $late; $null = $shell.BeginStop($null, $null) }
    }
    catch { $failure = Format-ITFoundValue $_.Exception.GetBaseException().Message 300 }

    $offered = [ordered]@{ error = $null; resultCode = $null; total = $null; items = @() }
    if ($read['OfferedError']) { $offered.error = Format-ITFoundValue ([string]$read['OfferedError']) 300 }
    elseif ($null -eq $read['Items']) { $offered.error = $(if ($failure) { $failure } else { 'The Windows Update Agent gave no answer.' }) }
    else {
        $items = @($read['Items'])
        $offered.resultCode = $read['ResultCode']
        $offered.total = $items.Count
        $offered.items = @($items | Select-Object -First $most | ForEach-Object { [ordered]@{ title = [string]$_.Title; updateId = [string]$_.UpdateId; revision = $_.Revision; type = [string]$_.Type } })
        # orcSucceeded is 2. Any other code means the list can lack updates, and the analysis does not use it.
        if ($offered.resultCode -ne 2) { $errors.Add([pscustomobject]@{ part = 'offered'; message = "The search ended with result code $(Format-ITFoundValue $offered.resultCode), so the list may not be complete." }) }
    }
    if ($offered.error) { $errors.Add([pscustomobject]@{ part = 'offered'; message = $offered.error }) }

    $scan = [ordered]@{ lastSuccessUtc = $null; error = $null }
    if ($read['LastSuccessUtc'] -is [datetime]) { $scan.lastSuccessUtc = & $utcText $read['LastSuccessUtc'] }
    elseif ($read['ScanError']) { $scan.error = Format-ITFoundValue ([string]$read['ScanError']) 300 }
    else { $scan.error = $(if ($failure) { $failure } else { 'Windows has no time of a successful scan.' }) }
    if ($scan.error -and $scan.error -ne $offered.error) { $errors.Add([pscustomobject]@{ part = 'scan'; message = $scan.error }) }

    $build = [ordered]@{ value = $null; error = $null }
    try {
        $parts = @(& $BuildReader)
        if ($parts.Count -ne 2 -or "$($parts[0])" -notmatch '^\d+$' -or "$($parts[1])" -notmatch '^\d+$') { throw "CurrentBuild and UBR are $(Format-ITFoundValue ($parts -join ' and ')), not two numbers." }
        $build.value = "$($parts[0]).$($parts[1])"
    }
    catch {
        $build.error = Format-ITFoundValue $_.Exception.GetBaseException().Message 300
        $errors.Add([pscustomobject]@{ part = 'build'; message = $build.error })
    }

    $sources = 'SetPolicyDrivenUpdateSourceForFeatureUpdates', 'SetPolicyDrivenUpdateSourceForQualityUpdates', 'SetPolicyDrivenUpdateSourceForDriverUpdates', 'SetPolicyDrivenUpdateSourceForOtherUpdates'
    $policyKey = 'SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'
    $policy = [ordered]@{
        state      = Select-ITLocalRegistryValue -Part (Get-ITLocalRegistryPart -SubKey 'SOFTWARE\Microsoft\WindowsUpdate\UpdatePolicy\PolicyState' -Errors $errors) -Name (@($sources) + 'UseUpdateClassPolicySource', 'IsDeferralIsActive', 'IsWUfBDualScanActive')
        # UseUpdateClassPolicySource is wanted here too, where Windows ignores it: it belongs in the subkey AU.
        configured = Select-ITLocalRegistryValue -Part (Get-ITLocalRegistryPart -SubKey $policyKey -Errors $errors) -Name (@($sources) + 'UseUpdateClassPolicySource', 'DisableDualScan', 'ProductVersion', 'TargetReleaseVersion', 'TargetReleaseVersionInfo') -Hidden 'WUServer'
        automatic  = Select-ITLocalRegistryValue -Part (Get-ITLocalRegistryPart -SubKey "$policyKey\AU" -Errors $errors) -Name 'UseUpdateClassPolicySource', 'UseWUServer'
    }

    $document = [ordered]@{
        schemaVersion = 1
        capturedUtc   = $captured.ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'", $culture)
        trigger       = 'Local'
        durationMs    = $watch.ElapsedMilliseconds
        scan          = $scan
        offered       = $offered
        build         = $build
        policy        = $policy
    }
    $summary = 'Windows Update: ' + $(if ($offered.error) { 'the offered updates were not read' } else { "$($offered.total) update$(if ($offered.total -ne 1) { 's' }) offered" }) +
        $(if ($scan.lastSuccessUtc) { ", last scan $($read['LastSuccessUtc'].ToString('d MMM yyyy, HH:mm', $culture)) UTC" } else { '' }) + '.'
    if ($errors.Count) { $summary += ' Not read: ' + (@($errors | ForEach-Object { "$($_.part) ($($_.message))" }) -join '; ') + '.' }
    [pscustomobject]@{ Document = $document; Errors = $errors.ToArray(); Summary = $summary }
}

# Asks the Windows Update Agent. Text for a runspace of its own: it can use nothing of the module.
$script:ITUpdateAgentReader = {
    param($Read)
    try {
        $automatic = New-Object -ComObject 'Microsoft.Update.AutoUpdate'
        # Documented as UTC; empty when no scan has succeeded.
        $last = $automatic.Results.LastSearchSuccessDate
        if ($last -is [datetime] -and $last.Year -gt 2000) { $Read['LastSuccessUtc'] = [datetime]::SpecifyKind($last, [System.DateTimeKind]::Utc) }
    }
    catch { $Read['ScanError'] = $_.Exception.GetBaseException().Message }
    try {
        $session = New-Object -ComObject 'Microsoft.Update.Session'
        $session.ClientApplicationID = 'IntuneTroubleshooter'
        $searcher = $session.CreateUpdateSearcher()
        $searcher.Online = $false
        $result = $searcher.Search('IsInstalled=0 and IsHidden=0')
        $items = New-Object 'System.Collections.Generic.List[object]'
        for ($i = 0; $i -lt $result.Updates.Count; $i++) {
            $update = $result.Updates.Item($i)
            $type = $(switch ([int]$update.Type) { 1 { 'Software' } 2 { 'Driver' } default { [string]$update.Type } })
            $items.Add([pscustomobject]@{ Title = [string]$update.Title; UpdateId = [string]$update.Identity.UpdateID; Revision = [int]$update.Identity.RevisionNumber; Type = $type })
        }
        $Read['ResultCode'] = [int]$result.ResultCode
        $Read['Items'] = $items.ToArray()
    }
    catch { $Read['OfferedError'] = $_.Exception.GetBaseException().Message }
}

# The build and its revision, from the 64-bit registry (read only).
$script:ITWindowsBuildReader = {
    $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)
    try {
        $key = $base.OpenSubKey('SOFTWARE\Microsoft\Windows NT\CurrentVersion', $false)
        if ($null -eq $key) { throw 'The CurrentVersion key could not be opened.' }
        try { $key.GetValue('CurrentBuild'); $key.GetValue('UBR') } finally { $key.Dispose() }
    }
    finally { $base.Dispose() }
}
