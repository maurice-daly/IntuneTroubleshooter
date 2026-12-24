function Get-ITLocalAdministrator {
    <#
    .SYNOPSIS
        Who is an administrator on this device, for a package collected on it: the reader's document, a summary, and the
        parts that could not be read.
    .DESCRIPTION
        Runs Get-ITAdministratorRecord with the two account events of the Security log, which needs an elevated session: in
        another the part is recorded as not read, and the rest is still there.
    .OUTPUTS
        An object with Document (schema 1, read by Read-ITAdministratorRecord), Summary, and Errors (part, message).
    #>
    [CmdletBinding()]
    param([datetime] $Now = [datetime]::UtcNow, [int] $Seconds = 60)
    $document = Get-ITAdministratorRecord -Now $Now -Trigger 'Local' -Seconds $Seconds -AccountEvents
    $names = 'members', 'accounts', 'laps', 'lapsEvents', 'policy', 'accountEvents'
    $failed = @(foreach ($name in $names) { if ($null -ne $document[$name].error) { [pscustomobject]@{ part = $name; message = Format-ITFoundValue $document[$name].error 300 } } })
    $members = $(if ($null -eq $document['members'].error) { "$(@($document['members'].items).Count) members" } else { 'the members could not be read' })
    [pscustomobject]@{
        Document = $document
        Summary  = '{0}; {1} of {2} parts read in {3}{4}.' -f $members, ($names.Count - $failed.Count), $names.Count, [string]::Format([cultureinfo]::InvariantCulture, '{0:N1} s', $document.durationMs / 1000), $(if ($failed.Count) { " (not read: $(@($failed | ForEach-Object { $_.part }) -join ', '))" })
        Errors   = $failed
    }
}

function Get-ITAdministratorRecord {
    # Who is in the local Administrators group, the local accounts, and which account Windows LAPS manages (never a
    # password), read only. In a runspace of its own: a name lookup that hangs is left at Seconds, and the parts read by
    # then are kept. -AccountEvents adds events 4720 (account created) and 4732 (added to this group) of the Security log.
    # The module and the collector script hold the same text: a unit test compares them.
    param([datetime] $Now, [string] $Trigger, [int] $Seconds = 45, [switch] $AccountEvents)
    $names = @('members', 'accounts', 'laps', 'lapsEvents', 'policy') + @(if ($AccountEvents) { 'accountEvents' })
    $read = [hashtable]::Synchronized(@{})
    $watch = [Diagnostics.Stopwatch]::StartNew()
    $code = {
        param($Read, $Names)
        $utc = { param($t) $t.ToUniversalTime().ToString('s') + 'Z' }
        $cut = { param($v, $max) $s = "$v"; if ($s.Length -gt $max) { $s.Substring(0, $max) } else { $s } }
        $get = { param($o, $name) $o.GetType().InvokeMember($name, 'GetProperty', $null, $o, $null) }
        $open = { param($path) [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64').OpenSubKey("SOFTWARE\$path") }
        # No matching event is not an error, and Windows without LAPS has no LAPS log.
        $find = {
            param($log, $query, $max)
            try { Get-WinEvent -LogName $log -FilterXPath $query -MaxEvents $max -ErrorAction Stop }
            catch { if ($_.FullyQualifiedErrorId -notmatch '^NoMatching(Events|Logs)Found') { throw } }
        }
        $data = { param($e) foreach ($d in ([xml]$e.ToXml()).GetElementsByTagName('Data')) { [ordered]@{ name = $d.GetAttribute('Name'); value = (& $cut $d.InnerText 300) } } }
        # How each part is read; $part is the part in the loop below.
        $how = @{
            members = {
                # By SID: the group's name is translated. ADSI lists a member whose name no longer resolves, too.
                $sid = New-Object Security.Principal.SecurityIdentifier 'S-1-5-32-544'
                $part.group = $sid.Translate([Security.Principal.NTAccount]).Value -replace '^.*\\'
                $part.method = 'ADSI'
                try {
                    Add-Type -AssemblyName System.DirectoryServices
                    $group = New-Object DirectoryServices.DirectoryEntry "WinNT://./$($part.group),group"
                    $part.items = @(foreach ($m in @($group.Invoke('Members'))) {
                            $i = [ordered]@{ sid = $null; name = $null; class = $null; error = $null }
                            try {
                                $path = "$(& $get $m 'ADsPath')" -replace '^WinNT://'
                                if ($path -match '(S-1-[0-9-]+)$') { $i.sid = $Matches[1] } else { $i.name = @($path -split '/' | Select-Object -Last 2) -join '\' }
                                $i.class = "$(& $get $m 'Class')"
                                if (-not $i.sid) {
                                    try { $i.sid = (New-Object Security.Principal.SecurityIdentifier ([byte[]](& $get $m 'objectSid')), 0).Value }
                                    catch { $i.sid = (New-Object Security.Principal.NTAccount $i.name).Translate([Security.Principal.SecurityIdentifier]).Value }
                                }
                            }
                            catch { $i.error = & $cut $_.Exception.GetBaseException().Message 300 }
                            $i
                        })
                    if (-not $part.items.Count) { throw 'ADSI listed no member.' }
                }
                catch {
                    $why = $_.Exception.GetBaseException().Message
                    $part.method = 'Get-LocalGroupMember'
                    try { $part.items = @(Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop | ForEach-Object { [ordered]@{ sid = "$($_.SID)"; name = $(if ($_.Name -notmatch '^S-1-') { "$($_.Name)" }); class = "$($_.ObjectClass)"; error = $null } }) }
                    catch { $part.items = @(); throw "ADSI: $why Get-LocalGroupMember: $($_.Exception.GetBaseException().Message)" }
                }
                $part.items = @($part.items | Sort-Object { "$($_.sid)$($_.name)" })
            }
            accounts = {
                $part.items = @(Get-CimInstance Win32_UserAccount -Filter 'LocalAccount=TRUE' -Property SID, Name, Disabled -OperationTimeoutSec 20 -ErrorAction Stop | Sort-Object SID | ForEach-Object { [ordered]@{ sid = "$($_.SID)"; name = "$($_.Name)"; disabled = $_.Disabled } })
            }
            laps = {
                # The policy roots in the order Windows LAPS looks at them: the first with a setting is the active one.
                $wanted = 'BackupDirectory', 'AdministratorAccountName', 'AutomaticAccountManagementEnabled', 'AutomaticAccountManagementTarget', 'AutomaticAccountManagementNameOrPrefix', 'AutomaticAccountManagementRandomizeName', 'AdmPwdEnabled', 'AdminAccountName'
                $roots = [ordered]@{ Csp = 'Microsoft\Policies\LAPS'; GroupPolicy = 'Microsoft\Windows\CurrentVersion\Policies\LAPS'; Local = 'Microsoft\Windows\CurrentVersion\LAPS\Config'; Legacy = 'Policies\Microsoft Services\AdmPwd' }
                $part.items = @(foreach ($root in $roots.Keys) {
                        $i = [ordered]@{ root = $root; error = $null; settings = 0; values = [ordered]@{} }
                        try {
                            $key = & $open $roots[$root]
                            if ($key) {
                                $i.settings = $key.ValueCount
                                foreach ($v in $wanted) { $found = $key.GetValue($v); if ($null -ne $found) { $i.values[$v] = $(if ($found -is [int]) { $found } else { & $cut $found 300 }) } }
                                $key.Dispose()
                            }
                        }
                        catch { $i.error = & $cut $_.Exception.GetBaseException().Message 300 }
                        $i
                    })
            }
            lapsEvents = {
                # 10020: LAPS set the account's password. It gives the account's name and RID.
                $part.items = @(foreach ($e in @(& $find 'Microsoft-Windows-LAPS/Operational' '*[System[(EventID=10020)]]' 1)) { if ($e) { [ordered]@{ id = $e.Id; record = $e.RecordId; utc = (& $utc $e.TimeCreated); data = @(& $data $e) } } })
            }
            policy = {
                $part.items = @(foreach ($p in @(@('LocalUsersAndGroups', 'Configure'), @('RestrictedGroups', 'ConfigureGroupMembership'))) {
                        $key = & $open "Microsoft\PolicyManager\current\device\$($p[0])"
                        if (-not $key) { continue }
                        $found = $key.GetValue($p[1])
                        $key.Dispose()
                        if ($found) { [ordered]@{ area = $p[0]; setting = $p[1]; value = (& $cut $found 20000) } }
                    })
            }
            accountEvents = {
                $first = Get-WinEvent -LogName Security -Oldest -MaxEvents 1 -ErrorAction Stop
                $part.logFirstUtc = & $utc $first.TimeCreated
                $part.items = @(foreach ($e in @(& $find 'Security' '*[System[(EventID=4720 or EventID=4732)]]' 500)) {
                        if (-not $e) { continue }
                        $f = @{}
                        foreach ($d in @(& $data $e)) { $f[$d.name] = $d.value }
                        if ($e.Id -eq 4732 -and $f.TargetSid -ne 'S-1-5-32-544') { continue }
                        [ordered]@{ id = $e.Id; record = $e.RecordId; utc = (& $utc $e.TimeCreated); sid = $(if ($e.Id -eq 4732) { $f.MemberSid } else { $f.TargetSid }); name = $(if ($e.Id -eq 4720) { $f.TargetUserName }); bySid = $f.SubjectUserSid; byName = $f.SubjectUserName }
                    })
            }
        }
        foreach ($name in $Names) {
            $clock = [Diagnostics.Stopwatch]::StartNew()
            $part = [ordered]@{ error = $null; durationMs = 0 }
            try { . $how[$name] }
            catch { $part.error = & $cut $_.Exception.GetBaseException().Message 500 }
            $part.durationMs = $clock.ElapsedMilliseconds
            $Read[$name] = $part
        }
    }
    $shell = [PowerShell]::Create().AddScript($code).AddArgument($read).AddArgument($names)
    $run = $shell.BeginInvoke()
    $failure = "Not read within $Seconds seconds."
    if ($run.AsyncWaitHandle.WaitOne($Seconds * 1000)) {
        try { $null = $shell.EndInvoke($run) } catch { $failure = "$($_.Exception.GetBaseException().Message)" }
        $shell.Dispose()
    }
    else { $null = $shell.BeginStop($null, $null) }
    $document = [ordered]@{ schemaVersion = 1; capturedUtc = $Now.ToUniversalTime().ToString('s') + 'Z'; trigger = $Trigger; durationMs = $watch.ElapsedMilliseconds }
    foreach ($name in $names) { $document[$name] = $(if ($null -ne $read[$name]) { $read[$name] } else { [ordered]@{ error = $failure; durationMs = $null } }) }
    $document
}
