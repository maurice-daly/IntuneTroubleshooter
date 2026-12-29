function Read-ITBitLockerRecord {
    <#
    .SYNOPSIS
        Reads the file of how BitLocker protected each drive when the device was read.
    .DESCRIPTION
        The file is IntuneTroubleshooter-LocalCollection/bitlocker.json in a package collected on the device, written by
        Get-ITLocalBitLocker: schemaVersion (1), capturedUtc, trigger, durationMs and volumes, with error (null, or why the
        drives could not be read), withoutLetter and items. An item has drive, the numbers type, conversion, percentage, flags,
        protection and method (each null when it could not be read), protectors (the number of key protectors by type) and
        errors.

        This reader checks the layout only; what the numbers mean is for Get-ITBitLockerState. A schemaVersion other than 1
        is an Error: the layout is unknown. Only the fields above are taken over, so a file changed by hand cannot
        bring a key protector ID or a recovery password into the result. Items without a drive letter count as Malformed.
        This function must not use module state: it also runs in parallel runspaces.
    .OUTPUTS
        IntuneTroubleshooter.BitLockerFile: Path, CapturedUtc, Trigger, Volumes (Error, WithoutLetter, Items), Malformed,
        Warnings, Error.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string] $Path,
        [string] $SourceFile = $Path
    )
    $captured = $null
    $trigger = $null
    $volumes = $null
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
    }
    catch { $failure = $_.Exception.GetBaseException().Message }
    [pscustomobject]@{
        PSTypeName  = 'IntuneTroubleshooter.BitLockerFile'
        Path        = $SourceFile
        CapturedUtc = $captured
        Trigger     = $trigger
        Volumes     = $volumes
        Malformed   = $malformed
        Warnings    = [string[]]$warnings.ToArray()
        Error       = $failure
    }
}
