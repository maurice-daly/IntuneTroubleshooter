function Read-ITBitLockerRecord {
    <#
    .SYNOPSIS
        Reads the file of how BitLocker protected each drive when the device was read.
    .DESCRIPTION
        The file is IntuneTroubleshooter-LocalCollection/bitlocker.json in a package collected on the device, written by
        Get-ITLocalBitLocker: schemaVersion (1), capturedUtc, trigger, durationMs and volumes, with error (null, or why the
        drives could not be read), withoutLetter and items. An item has drive, the numbers type, conversion, percentage, flags,
        protection and method (each null when it could not be read), protectors (the number of key protectors by type) and
        errors. From 30 December 2026 also policy (the names of the values Windows keeps the BitLocker policy in) and tasks
        (the scheduled tasks of BitLocker); an older file has neither, and both are then null in the result.

        This reader checks the layout only; what the numbers mean is for Get-ITBitLockerState. A schemaVersion other than 1
        is an Error: the layout is unknown. Only the fields above are taken over, so a file changed by hand cannot
        bring a key protector ID or a recovery password into the result. Items without a drive letter count as Malformed.
        This function must not use module state: it also runs in parallel runspaces.
    .OUTPUTS
        IntuneTroubleshooter.BitLockerFile: Path, CapturedUtc, Trigger, Volumes (Error, WithoutLetter, Items), Policy (Error,
        Present, Names, Truncated), Tasks (Error, Items), Malformed, Warnings, Error.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string] $Path,
        [string] $SourceFile = $Path
    )
    $captured = $null
    $trigger = $null
    $volumes = $null
    $policy = $null
    $tasks = $null
    $malformed = 0
    $failure = $null
    $warnings = New-Object 'System.Collections.Generic.List[string]'
    $number = {
        param($Value, [string] $Name)
        if ($null -eq $Value) { return }
        if ($Value -is [int] -or $Value -is [long]) { return [long]$Value }
        $warnings.Add("$Name '$(Format-ITFoundValue $Value 40)' is not a whole number.")
    }
    try {
        $document = ConvertFrom-ITJson -Text (Read-ITTextFile -Path $Path)
        if ($document -isnot [System.Management.Automation.PSCustomObject]) { throw 'The file does not hold a JSON object.' }
        $schema = Get-ITPropertyValue $document 'schemaVersion'
        if ($schema -ne 1) { throw "The file has schemaVersion '$(Format-ITFoundValue $schema)', which this version of the module does not read." }
        $raw = Get-ITPropertyValue $document 'capturedUtc'
        $captured = ConvertTo-ITUtcValue $raw
        if ($null -eq $captured) { $warnings.Add("capturedUtc '$(Format-ITFoundValue $raw)' is not a time.") }
        $trigger = Get-ITPropertyValue $document 'trigger'
        $found = Get-ITPropertyValue $document 'volumes'
        if ($found -isnot [System.Management.Automation.PSCustomObject]) { throw "The file has no 'volumes' object." }
        $read = [pscustomobject]@{ Error = $null; WithoutLetter = & $number (Get-ITPropertyValue $found 'withoutLetter') 'withoutLetter'; Items = [object[]]@() }
        $message = Get-ITPropertyValue $found 'error'
        if ($null -ne $message) { $read.Error = Format-ITFoundValue $message 500 }
        else {
            $list = Get-ITJsonArray (Get-ITPropertyValue $found 'items')
            if ($list -is [System.Management.Automation.PSCustomObject]) { $list = @($list) }
            if ($list -isnot [array]) { throw "volumes.items is '$(Format-ITFoundValue $list)', not a list." }
            $read.Items = [object[]]@(foreach ($item in $list) {
                    $drive = $(if ($item -is [System.Management.Automation.PSCustomObject]) { [string](Get-ITPropertyValue $item 'drive') })
                    if ($drive -notmatch '^[A-Za-z]:$') { $malformed++; continue }
                    $drive = $drive.ToUpperInvariant()
                    $protectors = $null
                    $raw = Get-ITPropertyValue $item 'protectors'
                    if ($raw -is [System.Management.Automation.PSCustomObject]) {
                        $protectors = @{}
                        foreach ($entry in $raw.PSObject.Properties) {
                            # [0-9], not \d: \d also matches the digits of other scripts, which [int] below refuses.
                            if ($entry.Name -notmatch '^[0-9]{1,3}$') { $warnings.Add("$drive protectors has an entry that is not a type number."); continue }
                            $count = & $number $entry.Value "$drive protectors.$($entry.Name)"
                            if ($null -ne $count) { $protectors[[int]$entry.Name] = $count }
                        }
                    }
                    elseif ($null -ne $raw) { $warnings.Add("$drive protectors is not an object.") }
                    $row = [ordered]@{ Drive = $drive }
                    foreach ($name in 'type', 'conversion', 'percentage', 'flags', 'protection', 'method') { $row[$name.Substring(0, 1).ToUpperInvariant() + $name.Substring(1)] = & $number (Get-ITPropertyValue $item $name) "$drive $name" }
                    $row.Protectors = $protectors
                    $texts = Get-ITPropertyValue $item 'errors'
                    $row.Errors = [string[]]@(foreach ($text in $texts) { if ($text -is [string]) { Format-ITFoundValue $text 300 } })
                    [pscustomobject]$row
                })
        }
        $volumes = $read

        # Windows PowerShell 5.1 can write a value that is not there as {}.
        $value = { param($From, [string] $Name) $one = Get-ITPropertyValue $From $Name; if ($one -is [System.Management.Automation.PSCustomObject] -and @($one.PSObject.Properties).Count -eq 0) { $null } else { $one } }
        $list = { param($From, [string] $Name) $all = Get-ITJsonArray (Get-ITPropertyValue $From $Name); foreach ($one in $all) { if ($null -ne $one) { $one } } }
        $found = Get-ITPropertyValue $document 'policy'
        if ($found -is [System.Management.Automation.PSCustomObject]) {
            $message = & $value $found 'error'
            $present = Get-ITPropertyValue $found 'present'
            if ($null -eq $message -and $present -isnot [bool]) { $message = 'The record does not say whether the key is there.'; $warnings.Add("policy.present '$(Format-ITFoundValue $present 40)' is not true or false.") }
            $names = @(& $list $found 'names' | Where-Object { $_ -is [string] -and $_ } | ForEach-Object { Format-ITFoundValue $_ 120 })
            $policy = [pscustomobject]@{ Error = $(if ($null -ne $message) { Format-ITFoundValue $message 500 }); Present = $(if ($null -eq $message) { $present }); Names = [string[]]$names; Truncated = (Get-ITPropertyValue $found 'truncated') -eq $true }
        }
        elseif ($null -ne $found) { $warnings.Add('policy is not an object.') }
        $found = Get-ITPropertyValue $document 'tasks'
        if ($found -is [System.Management.Automation.PSCustomObject]) {
            $message = & $value $found 'error'
            $tasks = [pscustomobject]@{
                Error = $(if ($null -ne $message) { Format-ITFoundValue $message 500 })
                Items = [object[]]@(foreach ($item in @(& $list $found 'items')) {
                        if ($item -isnot [System.Management.Automation.PSCustomObject] -or -not [string](Get-ITPropertyValue $item 'name')) { $malformed++; continue }
                        $name = Format-ITFoundValue (Get-ITPropertyValue $item 'name') 120
                        $failed = & $value $item 'error'
                        [pscustomobject]@{
                            Name = $name; State = Format-ITFoundValue (& $value $item 'state') 40
                            LastRunUtc = ConvertTo-ITUtcValue (& $value $item 'lastRunUtc')
                            LastResult = & $number (& $value $item 'lastResult') "task '$name' lastResult"
                            Error = $(if ($null -ne $failed) { Format-ITFoundValue $failed 300 })
                        }
                    })
            }
        }
        elseif ($null -ne $found) { $warnings.Add('tasks is not an object.') }
    }
    catch { $failure = $_.Exception.GetBaseException().Message }
    [pscustomobject]@{
        PSTypeName  = 'IntuneTroubleshooter.BitLockerFile'
        Path        = $SourceFile
        CapturedUtc = $captured
        Trigger     = $trigger
        Volumes     = $volumes
        Policy      = $policy
        Tasks       = $tasks
        Malformed   = $malformed
        Warnings    = [string[]]$warnings.ToArray()
        Error       = $failure
    }
}
