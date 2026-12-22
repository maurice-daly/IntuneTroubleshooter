function Get-ITLocalCimInstance {
    <#
    .SYNOPSIS
        The instances of one WMI class in root/cimv2, with only the given properties, read in-process through CIM with a
        time limit. Kept apart so tests replace it: tests never query the real system.
    .DESCRIPTION
        A read-only query (Get-CimInstance with the class and property names, -OperationTimeoutSec), like the registry
        check the collection makes in-process: no program is started and nothing is written. Errors are thrown for the
        caller to record.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)][string] $ClassName,
        [Parameter(Mandatory)][string[]] $Property,
        [ValidateRange(1, 600)][int] $TimeoutSeconds = 30
    )
    , [object[]]@(Get-CimInstance -Namespace 'root/cimv2' -ClassName $ClassName -Property $Property -OperationTimeoutSec $TimeoutSeconds -ErrorAction Stop)
}

function Get-ITLocalDeviceInfo {
    <#
    .SYNOPSIS
        Reads the device details of a local collection from WMI, for IntuneTroubleshooter-LocalCollection/device.json.
    .DESCRIPTION
        Queries each class of $script:ITLocalDeviceClasses (Win32_ComputerSystem, Win32_OperatingSystem, Win32_BIOS and
        Win32_Service) with Get-ITLocalCimInstance, each in its own try/catch and time limit, so a class that fails is
        recorded with its message and the others are still read; a failure never stops the collection. Values are kept
        as WMI gives them (text, or null); a value of another kind is written as text, and the reader reports it.
        Services are all the services WMI lists (not only those Services.json checks), sorted by name, so the list of
        checked services can change without collecting again.

        This is the module's own record, never a file in the form of Intune's msinfo32 output: a local package must
        never pass for one from Intune.
    .OUTPUTS
        An object with Document (the ordered dictionary to write as device.json), Errors (one object with class and
        message per class that failed) and Summary (one line for collection.json).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] $Account,
        [AllowEmptyString()][string] $ModuleVersion,
        [ValidateRange(1, 600)][int] $TimeoutSeconds = 30
    )
    $watch = [System.Diagnostics.Stopwatch]::StartNew()
    $captured = [datetime]::UtcNow
    $classes = [ordered]@{}
    $errors = New-Object 'System.Collections.Generic.List[object]'
    $culture = [cultureinfo]::InvariantCulture
    foreach ($name in $script:ITLocalDeviceClasses.Keys) {
        $properties = [string[]]$script:ITLocalDeviceClasses[$name].Properties
        $part = [ordered]@{ error = $null; durationMs = [long]0; instances = $null }
        $started = $watch.ElapsedMilliseconds
        try {
            $rows = New-Object 'System.Collections.Generic.List[object]'
            $keys = New-Object 'System.Collections.Generic.List[string]'
            # Assigned first: Get-ITLocalCimInstance returns its array as one object, which @(...) around the call would
            # nest, making the whole list one instance with no values (seen in the first real run, 19 December 2026).
            $found = Get-ITLocalCimInstance -ClassName $name -Property $properties -TimeoutSeconds $TimeoutSeconds
            foreach ($instance in $found) {
                if ($null -eq $instance) { continue }
                $row = [ordered]@{}
                foreach ($property in $properties) {
                    $value = Get-ITPropertyValue $instance $property
                    if ($null -ne $value -and $value -isnot [string]) { $value = [string]::Format($culture, '{0}', $value) }
                    $row[$property] = $value
                }
                $rows.Add($row)
                $keys.Add([string]$row[$properties[0]])
            }
            # Sorted by the first property (the service name), ordinally, so both editions write the same order.
            $ordered = $rows.ToArray()
            $sortKeys = $keys.ToArray()
            [Array]::Sort([Array]$sortKeys, [Array]$ordered, [System.Collections.IComparer][System.StringComparer]::Ordinal)
            $part.instances = $ordered
        }
        catch {
            $message = Format-ITFoundValue $_.Exception.GetBaseException().Message 500
            $part.error = $message
            $part.instances = $null
            $errors.Add([pscustomobject]@{ class = $name; message = $message })
        }
        $part.durationMs = $watch.ElapsedMilliseconds - $started
        $classes[$name] = $part
    }
    $document = [ordered]@{
        schemaVersion = 1
        tool          = 'New-IntuneDiagnosticPackage'
        moduleVersion = $ModuleVersion
        source        = 'WMI (CIM), namespace root/cimv2, queried in-process: no program was started'
        capturedUtc   = $captured.ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'", $culture)
        account       = $Account.Account
        elevated      = $Account.Elevated
        classes       = $classes
    }
    $read = @($classes.Keys | Where-Object { $null -eq $classes[$_].error })
    $services = $classes['Win32_Service']
    $summary = '{0} of {1} WMI classes read{2} in {3:N1} s.' -f $read.Count, $classes.Count, $(if ($null -eq $services.error) { " ($(@($services.instances).Count) services)" }), ($watch.ElapsedMilliseconds / 1000)
    if ($errors.Count) { $summary += ' Not read: ' + (@($errors | ForEach-Object { "$($_.class) ($($_.message))" }) -join '; ') + '.' }
    [pscustomobject]@{ Document = $document; Errors = $errors.ToArray(); Summary = $summary }
}
