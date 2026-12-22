function Read-ITDeviceInfoInput {
    <#
    .SYNOPSIS
        Reads the device details a package collected on the device holds from WMI (the source Local:DeviceInfo,
        IntuneTroubleshooter-LocalCollection/device.json) once, for the device and service facts.
    .DESCRIPTION
        A package from Intune has no device.json: Present is false, there are no problems, and the facts are made from
        the msinfo32 report exactly as before. When the file is there, the facts read it before msinfo32, class by class.
        Each problem is recorded with the file's name and never swallowed:
        - the file could not be read at all (Error): nothing in it is used, and Reason says why;
        - a WMI class that could not be queried when the package was collected (Error), or a part of the file that is
          missing or not as written (Unrecognised): that class is not used, and the facts fall back to msinfo32;
        - a value the file holds that is not recognised (Unrecognised), such as a service state Win32_Service does not
          document on a service the analysis checks: kept as found, never guessed.
        The same kind of value on a service the analysis does not check (UncheckedServiceValues, such as the StartMode
        'Unknown' WMI gives some services) is not a problem: Notes holds one line that counts those services, for the
        Limits of the report's Coverage page.
    .OUTPUTS
        An object with Info (an IntuneTroubleshooter.LocalDeviceInfo from Read-ITLocalDeviceInfo, or nothing), Present
        (the package has device.json), Path, Reason (why nothing in it can be used, when it is present and could not be
        read), Problems and Notes.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Session)
    $problems = New-Object 'System.Collections.Generic.List[object]'
    $notes = New-Object 'System.Collections.Generic.List[string]'
    $info = $null
    $present = $false
    $reason = $null
    $path = "$($script:ITLocalRecordFolder)/device.json"
    try {
        $status = @(Get-ITSourceStatus -Session $Session -Name 'Local:DeviceInfo')[0]
        $present = [bool]$status.Present
        if (@($status.Files).Count) { $path = [string]@($status.Files)[0] }
        if ($present) {
            $info = Get-ITSourceData -Session $Session -Name 'Local:DeviceInfo'
            $errors = @(@(Get-ITSourceStatus -Session $Session -Name 'Local:DeviceInfo')[0].Errors)
            if ($null -ne $info -and $info.Error) {
                $reason = "The device details from WMI could not be read: $($info.Error)"
                Add-ITFactProblem -List $problems -Area 'DeviceInfo' -Source $path -Message $info.Error
            }
            elseif ($null -eq $info) {
                $reason = "The device details from WMI ($path) could not be read: $(if ($errors.Count) { $errors -join '; ' } else { 'nothing was read from the file' })."
                Add-ITFactProblem -List $problems -Area 'DeviceInfo' -Source $path -Message $(if ($errors.Count) { $errors -join '; ' } else { 'Nothing was read from the file.' })
            }
            else {
                foreach ($text in $errors) { Add-ITFactProblem -List $problems -Area 'DeviceInfo' -Source $path -Message $text }
                foreach ($part in $info.Classes.Values) {
                    if ($part.Read) { continue }
                    Add-ITFactProblem -List $problems -Area 'DeviceInfo' -Source $path -Message $part.Problem -Kind $(if ($part.Failed) { 'Error' } else { 'Unrecognised' })
                }
                foreach ($note in $info.Unrecognised) { Add-ITFactProblem -List $problems -Area 'DeviceInfo' -Source $path -Message $note -Kind Unrecognised }
                $quiet = @(if ($info.PSObject.Properties['UncheckedServiceValues']) { $info.UncheckedServiceValues })
                if ($quiet.Count) {
                    $names = New-Object System.Collections.Hashtable ([System.StringComparer]::OrdinalIgnoreCase)
                    $groups = foreach ($group in $quiet) {
                        $services = @($group.Services)
                        foreach ($name in $services) { $names[[string]$name] = $true }
                        "$($group.Property) '$($group.Value)' on $($services.Count) ($(Format-ITFoundValue (($services | Select-Object -First 5) -join ', ') 200)$(if ($services.Count -gt 5) { ', ...' }))"
                    }
                    $notes.Add("WMI ($path) gave $($names.Count) $(if ($names.Count -eq 1) { 'service' } else { 'services' }) that the analysis does not check a value Win32_Service does not document: $(@($groups) -join '; '). The values are kept as found and not used.")
                }
            }
        }
    }
    catch {
        $reason = "The device details from WMI ($path) could not be read: $(Get-ITErrorText $_)"
        Add-ITFactProblem -List $problems -Area 'DeviceInfo' -Source $path -Message (Get-ITErrorText $_)
    }
    [pscustomobject]@{ Info = $info; Present = $present; Path = $path; Reason = $reason; Problems = $problems.ToArray(); Notes = [string[]]$notes.ToArray() }
}

function Get-ITDeviceInfoClass {
    <#
    .SYNOPSIS
        One WMI class of the device details (Read-ITDeviceInfoInput): its part when it was read, or why it cannot be
        used, with the status a fact that has no other source takes.
    .OUTPUTS
        An object with Part (the class's part, or nothing), Row (its first instance, or nothing), Status (Found,
        Unreadable or Unrecognised) and Problem (with the file's name).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $DeviceInfo, [Parameter(Mandatory)][string] $Class)
    $no = { param([string] $Status, [string] $Problem) [pscustomobject]@{ Part = $null; Row = $null; Status = $Status; Problem = $Problem } }
    if ($null -eq $DeviceInfo.Info -or $DeviceInfo.Info.Error) {
        return & $no 'Unreadable' $(if ($DeviceInfo.Reason) { $DeviceInfo.Reason } else { "The device details from WMI ($($DeviceInfo.Path)) could not be read." })
    }
    $part = $(if ($DeviceInfo.Info.Classes.Contains($Class)) { $DeviceInfo.Info.Classes[$Class] })
    if ($null -eq $part) { return & $no 'Unrecognised' "$($DeviceInfo.Path) has no part for $Class." }
    if (-not $part.Read) { return & $no $(if ($part.Failed) { 'Unreadable' } else { 'Unrecognised' }) "$($DeviceInfo.Path): $($part.Problem)" }
    [pscustomobject]@{ Part = $part; Row = $(if (@($part.Instances).Count) { @($part.Instances)[0] }); Status = 'Found'; Problem = $null }
}
