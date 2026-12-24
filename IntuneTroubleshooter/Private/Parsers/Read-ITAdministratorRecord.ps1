function Read-ITAdministratorRecord {
    <#
    .SYNOPSIS
        Reads one file of who was a local administrator on the device.
    .DESCRIPTION
        The file is administrators/<yyyyMMddTHHmmssZ>.json in the Autopilot collector's ZIP, or
        IntuneTroubleshooter-LocalCollection/administrators.json in a package collected on the device. Both are written by
        Get-ITAdministratorRecord: schemaVersion (1), capturedUtc, trigger, durationMs and the parts members, accounts,
        laps, lapsEvents, policy and, in a package collected on the device only, accountEvents. Each has error (null, or
        why it could not be read), durationMs and items; members has group and method too, accountEvents logFirstUtc.

        This reader checks the layout only; what it means is for Get-ITLocalAdministratorFact. A schemaVersion other than
        1 is an Error: the layout is unknown. A part that is missing, or without its list, is a part with Error saying so,
        and is listed in Warnings; accountEvents is allowed to be missing. Items that are not objects count as Malformed.
        This function must not use module state: it also runs in parallel runspaces.
    .OUTPUTS
        IntuneTroubleshooter.AdministratorFile: Path, CapturedUtc, Trigger, Parts (name to an object with Name, Error,
        Failed, Items, Group, Method, LogFirstUtc), Malformed, Warnings, Error.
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
        foreach ($name in 'members', 'accounts', 'laps', 'lapsEvents', 'policy', 'accountEvents') {
            $there = $null -ne $document.PSObject.Properties[$name]
            if (-not $there -and $name -eq 'accountEvents') { continue }
            $part = [pscustomobject]@{ Name = $name; Error = $null; Failed = $false; Items = [object[]]@(); Group = $null; Method = $null; LogFirstUtc = $null }
            $read[$name] = $part
            $found = Get-ITPropertyValue $document $name
            if ($found -isnot [System.Management.Automation.PSCustomObject]) {
                $part.Error = $(if (-not $there) { "The file has no part '$name'." } else { "The part '$name' is '$(Format-ITFoundValue $found)', not an object." })
                $warnings.Add($part.Error)
                continue
            }
            foreach ($field in @(@{ Name = 'group'; To = 'Group' }, @{ Name = 'method'; To = 'Method' })) {
                $raw = Get-ITPropertyValue $found $field.Name
                if ($null -ne $raw) { $part.($field.To) = Format-ITFoundValue $raw 100 }
            }
            $raw = Get-ITPropertyValue $found 'logFirstUtc'
            if ($null -ne $raw) {
                $part.LogFirstUtc = ConvertTo-ITUtcValue $raw
                if ($null -eq $part.LogFirstUtc) { $warnings.Add("$name.logFirstUtc '$(Format-ITFoundValue $raw)' is not a time.") }
            }
            $message = Get-ITPropertyValue $found 'error'
            if ($null -ne $message) { $part.Failed = $true; $part.Error = Format-ITFoundValue $message 500; continue }
            $list = Get-ITJsonArray (Get-ITPropertyValue $found 'items')
            if ($list -is [System.Management.Automation.PSCustomObject]) { $list = @($list) }
            if ($list -isnot [array]) { $part.Error = "The part '$name' has items '$(Format-ITFoundValue $list)', not a list."; $warnings.Add($part.Error); continue }
            $part.Items = [object[]]@(foreach ($item in $list) { if ($item -is [System.Management.Automation.PSCustomObject]) { $item } else { $malformed++ } })
        }
        $parts = $read
    }
    catch { $failure = $_.Exception.GetBaseException().Message }
    [pscustomobject]@{
        PSTypeName  = 'IntuneTroubleshooter.AdministratorFile'
        Path        = $SourceFile
        CapturedUtc = $captured
        Trigger     = $trigger
        Parts       = $parts
        Malformed   = $malformed
        Warnings    = [string[]]$warnings.ToArray()
        Error       = $failure
    }
}
