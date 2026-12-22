function Read-ITLocalDeviceInfo {
    <#
    .SYNOPSIS
        Reads IntuneTroubleshooter-LocalCollection/device.json, the device details New-IntuneDiagnosticPackage reads from
        WMI on the device in place of the msinfo32 report.
    .DESCRIPTION
        The file (schema 1) is written by Get-ITLocalDeviceInfo: schemaVersion, tool, moduleVersion, source,
        capturedUtc, account, elevated, and classes, an object with one part per WMI class of $script:ITLocalDeviceClasses.
        Each part has error (null, or the message of a query that failed when the package was collected), durationMs and
        instances (null after an error, else a list of objects with the class's properties, by their CIM names).

        Nothing is guessed and nothing unexpected is taken as normal:
        - Text that is not a JSON object, or a schemaVersion other than 1, stops the reading (Error): the layout is
          unknown.
        - A class that could not be queried is a part with Failed true and Problem saying so, with the message.
        - A part that is missing, not an object, without a list of instances, or (for a class Windows has one instance
          of) with no instance or more than one, is not read: Problem says why, and it is listed in Warnings.
        - A property that is missing or not text, an instance that is not an object, a service without a name or listed
          twice, a service State or StartMode that is not one of the documented values given (-State, -StartMode,
          compared ordinally), a tool, account, elevated, capturedUtc or durationMs that is not recognised: listed in
          Unrecognised and Warnings with what was found, cut to 100 characters. A value is kept as found; one that is
          not text is not kept.
        - With -Checked, a State or StartMode not documented, on a service that is not one the analysis checks, is not
          a problem: such values are grouped in UncheckedServiceValues (property, value as found, the services), for
          one quiet note, and kept as found. WMI gives some services a StartMode 'Unknown', which Win32_Service does not
          document. Without -Checked every service is treated as checked.
        Fields the module does not know are ignored.
    .PARAMETER State
        The State values Win32_Service documents (Data/Facts/Services.json states).
    .PARAMETER StartMode
        The StartMode values Win32_Service documents (Data/Facts/Services.json startModes).
    .PARAMETER Checked
        The names of the services the analysis checks (Data/Facts/Services.json services), compared ignoring case, as
        Windows does for service names.
    .OUTPUTS
        IntuneTroubleshooter.LocalDeviceInfo: Path, CapturedUtc, Account, Elevated, ModuleVersion, Classes (an ordered
        dictionary of class name to part: Class, Read, Failed, Problem, DurationMs, Instances), Unrecognised,
        UncheckedServiceValues (Property, Value, Services), Malformed, Warnings, Error.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseLiteralInitializerForHashtable', '', Justification = 'Values are compared ordinally.')]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string] $Path,
        [string] $SourceFile = $Path,
        [Parameter(Mandatory)][AllowEmptyCollection()][string[]] $State,
        [Parameter(Mandatory)][AllowEmptyCollection()][string[]] $StartMode,
        [AllowEmptyCollection()][string[]] $Checked
    )
    $quote = { param($Value) "'$(Format-ITFoundValue $Value)'" }
    $notes = New-Object 'System.Collections.Generic.List[string]'
    $classes = [ordered]@{}
    foreach ($name in $script:ITLocalDeviceClasses.Keys) {
        $classes[$name] = [pscustomobject]@{
            PSTypeName = 'IntuneTroubleshooter.LocalDeviceClass'
            Class      = $name
            Read       = $false
            Failed     = $false
            Problem    = $null
            DurationMs = $null
            Instances  = [object[]]@()
        }
    }
    $result = [pscustomobject]@{
        PSTypeName    = 'IntuneTroubleshooter.LocalDeviceInfo'
        Path          = $SourceFile
        CapturedUtc   = $null
        Account       = $null
        Elevated      = $null
        ModuleVersion = $null
        Classes       = $classes
        Unrecognised  = [string[]]@()
        UncheckedServiceValues = [object[]]@()
        Malformed     = 0
        Warnings      = [string[]]@()
        Error         = $null
    }
    $states = New-Object System.Collections.Hashtable ([System.StringComparer]::Ordinal)
    foreach ($value in $State) { $states[$value] = $true }
    $modes = New-Object System.Collections.Hashtable ([System.StringComparer]::Ordinal)
    foreach ($value in $StartMode) { $modes[$value] = $true }
    $checkedNames = $null
    if ($PSBoundParameters.ContainsKey('Checked')) {
        $checkedNames = New-Object System.Collections.Hashtable ([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($value in $Checked) { if ($value) { $checkedNames[$value] = $true } }
    }
    $quiet = New-Object System.Collections.Hashtable ([System.StringComparer]::Ordinal)

    try {
        $document = ConvertFrom-ITJson -Text (Read-ITTextFile -Path $Path)
        if ($document -isnot [System.Management.Automation.PSCustomObject]) { throw 'it does not hold a JSON object' }
        $schema = Get-ITPropertyValue $document 'schemaVersion'
        if ($schema -ne 1 -or ($schema -isnot [int] -and $schema -isnot [long])) { throw "its schemaVersion $(& $quote $schema) is not one this module reads (1)" }

        $tool = Get-ITPropertyValue $document 'tool'
        if ($tool -cne 'New-IntuneDiagnosticPackage') { $notes.Add("tool $(& $quote $tool) is not New-IntuneDiagnosticPackage") }
        $version = Get-ITPropertyValue $document 'moduleVersion'
        if ($version -is [string] -and $version -match '^\d+(\.\d+){1,3}(-[A-Za-z0-9.]+)?$') { $result.ModuleVersion = $version } else { $notes.Add("moduleVersion $(& $quote $version) is not a version") }
        $raw = Get-ITPropertyValue $document 'capturedUtc'
        $result.CapturedUtc = ConvertTo-ITUtcValue $raw
        if ($null -eq $result.CapturedUtc) { $notes.Add("capturedUtc $(& $quote $raw) is not a time") }
        $account = Get-ITPropertyValue $document 'account'
        if ($account -is [string] -and 'System', 'Administrator', 'Service', 'StandardUser' -ccontains $account) { $result.Account = $account } else { $notes.Add("unrecognised account $(& $quote $account)") }
        $elevated = Get-ITPropertyValue $document 'elevated'
        if ($elevated -is [bool]) { $result.Elevated = $elevated } else { $notes.Add("elevated $(& $quote $elevated) is not true or false") }

        $parts = Get-ITPropertyValue $document 'classes'
        if ($parts -isnot [System.Management.Automation.PSCustomObject]) {
            foreach ($part in $classes.Values) { $part.Problem = "$($part.Class) is not in the file: its classes $(& $quote $parts) is not an object." }
        }
        else {
            foreach ($name in $script:ITLocalDeviceClasses.Keys) {
                $part = $classes[$name]
                $properties = [string[]]$script:ITLocalDeviceClasses[$name].Properties
                $single = [bool]$script:ITLocalDeviceClasses[$name].Single
                $found = Get-ITPropertyValue $parts $name
                if ($null -eq $found) { $part.Problem = "$name is not in the file."; continue }
                if ($found -isnot [System.Management.Automation.PSCustomObject]) { $part.Problem = "$name $(& $quote $found) is not an object."; continue }
                $duration = Get-ITPropertyValue $found 'durationMs'
                if (($duration -is [int] -or $duration -is [long]) -and $duration -ge 0) { $part.DurationMs = $duration }
                elseif ($null -ne $duration) { $notes.Add("$name durationMs $(& $quote $duration) is not a duration") }
                $failure = Get-ITPropertyValue $found 'error'
                if ($null -ne $failure) {
                    if ($failure -is [string]) { $part.Failed = $true; $part.Problem = "$name could not be queried when the package was collected: $(Format-ITFoundValue $failure 300)" }
                    else { $part.Problem = "$name has an error $(& $quote $failure) that is not text." }
                    continue
                }
                $instances = Get-ITPropertyValue $found 'instances'
                if ($instances -isnot [System.Array] -and $instances -isnot [System.Collections.IList]) { $part.Problem = "$name has no list of instances (found $(& $quote $instances))."; continue }
                $rows = New-Object 'System.Collections.Generic.List[object]'
                $index = 0
                $notObjects = 0
                foreach ($instance in $instances) {
                    $index++
                    if ($instance -isnot [System.Management.Automation.PSCustomObject]) { $notObjects++; continue }
                    $row = [ordered]@{ Index = $index }
                    foreach ($property in $properties) {
                        $value = $null
                        $there = $null -ne $instance.PSObject.Properties[$property]
                        if ($there) { $value = $instance.PSObject.Properties[$property].Value }
                        if (-not $there) { $notes.Add("$name instance $index has no $property") }
                        elseif ($null -ne $value -and $value -isnot [string]) { $notes.Add("$name instance $index $property $(& $quote $value) is not text"); $value = $null }
                        $row[$property] = $value
                    }
                    $rows.Add([pscustomobject]$row)
                }
                if ($notObjects) { $notes.Add("$name has $notObjects instance(s) that are not objects, which were left out"); $result.Malformed += $notObjects }
                if ($single -and $rows.Count -ne 1) {
                    $part.Problem = $(if ($rows.Count -eq 0) { "$name has no instance in the file." } else { "$name has $($rows.Count) instances in the file, where Windows has one, so none is used." })
                    continue
                }
                $part.Instances = $rows.ToArray()
                $part.Read = $true
            }

            # Services: a name to match on, once each, and the values Win32_Service documents.
            $services = $classes['Win32_Service']
            if ($services.Read) {
                $seen = New-Object System.Collections.Hashtable ([System.StringComparer]::OrdinalIgnoreCase)
                $odd = New-Object System.Collections.Hashtable ([System.StringComparer]::Ordinal)
                foreach ($row in $services.Instances) {
                    if (-not $row.Name) { $notes.Add("Win32_Service instance $($row.Index) has no Name"); continue }
                    $seen[$row.Name] = 1 + [int]$seen[$row.Name]
                    foreach ($check in @(@('State', $states), @('StartMode', $modes))) {
                        $value = $row.($check[0])
                        if ($null -ne $value -and $check[1][$value]) { continue }
                        if ($null -ne $checkedNames -and -not $checkedNames.ContainsKey([string]$row.Name)) {
                            # Not a service the analysis checks: one quiet note, not a problem (UncheckedServiceValues).
                            $key = "$($check[0]) $(& $quote $value)"
                            if (-not $quiet.ContainsKey($key)) { $quiet[$key] = [pscustomobject]@{ Property = $check[0]; Value = Format-ITFoundValue $value; Services = New-Object 'System.Collections.Generic.List[string]' } }
                            $quiet[$key].Services.Add($row.Name)
                            continue
                        }
                        $key = "Win32_Service unrecognised $($check[0]) $(& $quote $value)"
                        if (-not $odd.ContainsKey($key)) { $odd[$key] = New-Object 'System.Collections.Generic.List[string]' }
                        $odd[$key].Add($row.Name)
                    }
                }
                foreach ($key in @($odd.Keys | Sort-Object)) {
                    $names = $odd[$key]
                    $notes.Add("$key ($($names.Count) service(s): $(Format-ITFoundValue (($names | Select-Object -First 5) -join ', ') 200)$(if ($names.Count -gt 5) { ', ...' }))")
                }
                foreach ($name in @($seen.Keys | Sort-Object)) { if ($seen[$name] -gt 1) { $notes.Add("Win32_Service lists $(& $quote $name) $($seen[$name]) times; the first is used") } }
                $result.UncheckedServiceValues = [object[]]@(foreach ($key in @($quiet.Keys | Sort-Object)) {
                        [pscustomobject]@{ Property = $quiet[$key].Property; Value = $quiet[$key].Value; Services = [string[]]$quiet[$key].Services.ToArray() }
                    })
            }
        }
    }
    catch {
        $result.Error = "$SourceFile could not be read: $(Format-ITFoundValue $_.Exception.GetBaseException().Message 300)"
        foreach ($part in $classes.Values) { $part.Problem = $result.Error; $part.Read = $false; $part.Instances = [object[]]@() }
        $result.UncheckedServiceValues = [object[]]@()
    }
    $result.Unrecognised = $notes.ToArray()
    $warnings = New-Object 'System.Collections.Generic.List[string]'
    if ($null -eq $result.Error) {
        foreach ($part in $classes.Values) { if (-not $part.Read) { $warnings.Add($part.Problem) } }
        foreach ($note in $notes) { $warnings.Add("Unrecognised: $note.") }
    }
    $result.Warnings = $warnings.ToArray()
    $result
}

# The layout of IntuneTroubleshooter-LocalCollection/device.json: the WMI classes (namespace root/cimv2) a local
# collection reads in place of msinfo32 /report, each with the properties it keeps, by their CIM names, which do not
# change with the display language. Single: Windows has one instance of the class. msinfo32's System Summary and
# Services table are made from these classes (its Services table from Win32_Service, which documents the State and
# StartMode values Services.json lists). Get-ITLocalDeviceInfo writes the file and Read-ITLocalDeviceInfo reads it.
$script:ITLocalDeviceClasses = [ordered]@{
    Win32_ComputerSystem  = @{ Properties = @('Name', 'Manufacturer', 'Model'); Single = $true }
    Win32_OperatingSystem = @{ Properties = @('Caption', 'Version', 'BuildNumber'); Single = $true }
    Win32_BIOS            = @{ Properties = @('SerialNumber', 'SMBIOSBIOSVersion'); Single = $true }
    Win32_Service         = @{ Properties = @('Name', 'DisplayName', 'State', 'StartMode'); Single = $false }
}
