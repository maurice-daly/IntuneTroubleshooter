function Read-ITDeliveryOptimization {
    <#
    .SYNOPSIS
        Reads one file of what Windows' DeliveryOptimization cmdlets reported on the device.
    .DESCRIPTION
        The file is delivery-optimization/<yyyyMMddTHHmmssZ>.json in the Autopilot collector's ZIP, or
        IntuneTroubleshooter-LocalCollection/delivery-optimization.json in a package collected on the device. Both are
        written by Get-ITDeliveryOptimization in Collector/Invoke-DeviceTest.ps1: schemaVersion (1), capturedUtc, trigger,
        durationMs and five parts, each with error (null, or the message of a cmdlet that failed) and durationMs: config, month and
        now with values (an object of the cmdlet's properties), files with items and total, log with items (errors
        grouped by code, HTTP status and function), total, entries, firstUtc and lastUtc.

        This reader checks the layout only; what the values mean is for Get-ITDeliveryOptimizationFact. A schemaVersion
        other than 1 is an Error: the layout is unknown. A part that is missing, or without what it should hold, is a
        part with Error saying so, and is listed in Warnings. Items that are not objects count as Malformed.
        This function must not use module state: it also runs in parallel runspaces.
    .OUTPUTS
        IntuneTroubleshooter.DeliveryOptimizationFile: Path, CapturedUtc, Trigger, Parts (name to an object with Error,
        Failed, Values, Items, Total, Entries, FirstUtc, LastUtc), Malformed, Warnings, Error.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string] $Path,
        [string] $SourceFile = $Path
    )
    $captured = $null
    $trigger = $null
    $parts = $null
    $malformed = 0
    $failure = $null
    $warnings = New-Object 'System.Collections.Generic.List[string]'
    try {
        $document = ConvertFrom-ITJson -Text (Read-ITTextFile -Path $Path)
        if ($document -isnot [System.Management.Automation.PSCustomObject]) { throw 'The file does not hold a JSON object.' }
        $schema = Get-ITPropertyValue $document 'schemaVersion'
        if ($schema -ne 1) { throw "The file has schemaVersion '$(Format-ITFoundValue $schema)', which this version of the module does not read." }
        $raw = Get-ITPropertyValue $document 'capturedUtc'
        $captured = ConvertTo-ITUtcValue $raw
        if ($null -eq $captured) { $warnings.Add("capturedUtc '$(Format-ITFoundValue $raw)' is not a time.") }
        $trigger = Get-ITPropertyValue $document 'trigger'
        $read = [ordered]@{}
        foreach ($name in 'config', 'month', 'now', 'files', 'log') {
            $part = [pscustomobject]@{ Name = $name; Error = $null; Failed = $false; Values = $null; Items = [object[]]@(); Total = $null; Entries = $null; FirstUtc = $null; LastUtc = $null }
            $read[$name] = $part
            $found = Get-ITPropertyValue $document $name
            if ($found -isnot [System.Management.Automation.PSCustomObject]) {
                $part.Error = $(if ($null -eq $document.PSObject.Properties[$name]) { "The file has no part '$name'." } else { "The part '$name' is '$(Format-ITFoundValue $found)', not an object." })
                $warnings.Add($part.Error)
                continue
            }
            $message = Get-ITPropertyValue $found 'error'
            if ($null -ne $message) { $part.Failed = $true; $part.Error = Format-ITFoundValue $message 500; continue }
            if ($name -in 'config', 'month', 'now') {
                $values = Get-ITPropertyValue $found 'values'
                if ($values -is [System.Management.Automation.PSCustomObject]) { $part.Values = $values }
                else { $part.Error = "The part '$name' has values '$(Format-ITFoundValue $values)', not an object."; $warnings.Add($part.Error) }
                continue
            }
            $list = Get-ITJsonArray (Get-ITPropertyValue $found 'items')
            if ($list -is [System.Management.Automation.PSCustomObject]) { $list = @($list) }
            if ($list -isnot [array]) { $part.Error = "The part '$name' has items '$(Format-ITFoundValue $list)', not a list."; $warnings.Add($part.Error); continue }
            $part.Items = [object[]]@(foreach ($item in $list) { if ($item -is [System.Management.Automation.PSCustomObject]) { $item } else { $malformed++ } })
            $part.Total = Get-ITPropertyValue $found 'total'
            $part.Entries = Get-ITPropertyValue $found 'entries'
            foreach ($field in @(@{ Name = 'firstUtc'; To = 'FirstUtc' }, @{ Name = 'lastUtc'; To = 'LastUtc' })) {
                $raw = Get-ITPropertyValue $found $field.Name
                if ($null -eq $raw) { continue }
                $part.($field.To) = ConvertTo-ITUtcValue $raw
                if ($null -eq $part.($field.To)) { $warnings.Add("$name.$($field.Name) '$(Format-ITFoundValue $raw)' is not a time.") }
            }
        }
        $parts = $read
    }
    catch { $failure = $_.Exception.GetBaseException().Message }
    [pscustomobject]@{
        PSTypeName  = 'IntuneTroubleshooter.DeliveryOptimizationFile'
        Path        = $SourceFile
        CapturedUtc = $captured
        Trigger     = $trigger
        Parts       = $parts
        Malformed   = $malformed
        Warnings    = [string[]]$warnings.ToArray()
        Error       = $failure
    }
}
