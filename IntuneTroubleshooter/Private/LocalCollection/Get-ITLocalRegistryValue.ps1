function Get-ITLocalRegistryValue {
    <#
    .SYNOPSIS
        The values of one key of HKEY_LOCAL_MACHINE (64-bit view) and of its subkeys down to -Depth, read only. Kept apart
        so tests replace it: tests never read the real registry.
    .DESCRIPTION
        For the module's own records of a local collection (hello.json, hybrid-join.json), which hold a few named policy
        keys, not an export. A number is kept as a number and text as text, cut to 500 characters; the lines of a
        multi-string are joined with ' | '; of binary data only the length is kept, as '<n bytes>'. Environment names in
        a value are not expanded. A subkey that cannot be opened is counted in Unreadable and the rest is still read.
        Reading stops at -MaxValues values, and Truncated then says so.
    .OUTPUTS
        An object with Present (false when the key does not exist, and then nothing else is set), Keys (the paths read,
        relative to the key, '' for the key itself), Values (ordered dictionaries with key, name, type and data),
        Unreadable and Truncated.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][ValidatePattern('^(SOFTWARE|SYSTEM)\\[^*?]+$')][string] $SubKey,
        [ValidateRange(0, 8)][int] $Depth = 0,
        [ValidateRange(1, 5000)][int] $MaxValues = 500
    )
    $result = [pscustomobject]@{ Present = $false; Keys = [string[]]@(); Values = @(); Unreadable = 0; Truncated = $false }
    $queue = New-Object 'System.Collections.Generic.Queue[object]'
    $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)
    try {
        $top = $base.OpenSubKey($SubKey, $false)
        if ($null -eq $top) { return $result }
        $result.Present = $true
        $keys = New-Object 'System.Collections.Generic.List[string]'
        $values = New-Object 'System.Collections.Generic.List[object]'
        $queue.Enqueue(@{ Key = $top; Path = ''; Level = 0 })
        while ($queue.Count) {
            $entry = $queue.Dequeue()
            $key = $entry.Key
            try {
                $keys.Add($entry.Path)
                foreach ($name in ($key.GetValueNames() | Sort-Object)) {
                    if ($values.Count -ge $MaxValues) { $result.Truncated = $true; break }
                    $kind = $key.GetValueKind($name)
                    $raw = $key.GetValue($name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
                    $data = $(switch ($kind) {
                            'DWord' { [long]([uint32]([int]$raw -band 0xFFFFFFFFL)) }
                            'QWord' { [long]$raw }
                            'MultiString' { Format-ITFoundValue (@($raw) -join ' | ') 500 }
                            'Binary' { "<$(@($raw).Count) bytes>" }
                            default { Format-ITFoundValue ([string]$raw) 500 }
                        })
                    $values.Add([ordered]@{ key = $entry.Path; name = $name; type = [string]$kind; data = $data })
                }
                if ($entry.Level -lt $Depth -and -not $result.Truncated) {
                    foreach ($child in ($key.GetSubKeyNames() | Sort-Object)) {
                        $path = $(if ($entry.Path) { "$($entry.Path)\$child" } else { $child })
                        try {
                            $opened = $key.OpenSubKey($child, $false)
                            if ($null -ne $opened) { $queue.Enqueue(@{ Key = $opened; Path = $path; Level = $entry.Level + 1 }) }
                        }
                        # Expected, and not a failure of the read: a subkey this account may not open. It is counted,
                        # the record says how many, and the rest is still read.
                        catch { $result.Unreadable++ }
                    }
                }
            }
            finally { $key.Dispose() }
        }
        $result.Keys = [string[]]$keys.ToArray()
        $result.Values = $values.ToArray()
        $result
    }
    finally {
        # Subkeys opened and not read yet, when reading a key before them failed: closed here, not left to the garbage
        # collector.
        foreach ($entry in $queue) { $entry.Key.Dispose() }
        $base.Dispose()
    }
}

function Select-ITLocalRegistryValue {
    <#
    .SYNOPSIS
        A registry part (Get-ITLocalRegistryPart) with only the named values, for a key that can hold more than the analysis
        needs. The part itself is changed and returned.
    .PARAMETER Name
        The values to keep, whatever subkey they are in.
    .PARAMETER Hidden
        Values of which only that they are set is kept: data is then '(set)', or null when the value is empty. For the name of
        an internal server (ADR-0013).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Part, [Parameter(Mandatory)][string[]] $Name, [string[]] $Hidden = @())
    $Part.values = @(foreach ($value in $Part.values) {
            if ($Name -contains $value.name) { $value }
            elseif ($Hidden -contains $value.name) { [ordered]@{ key = $value.key; name = $value.name; type = $value.type; data = $(if ("$($value.data)".Trim()) { '(set)' } else { $null }) } }
        })
    $Part
}

function Get-ITLocalRegistryPart {
    <#
    .SYNOPSIS
        One key read with Get-ITLocalRegistryValue, as the part a record of a local collection holds: path, present, error,
        keys, values, unreadable and truncated. A failure is the part's error and is added to -Errors; it is never thrown.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string] $SubKey,
        [int] $Depth = 0,
        [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[object]] $Errors
    )
    $part = [ordered]@{ path = "HKLM\$SubKey"; present = $null; error = $null; keys = @(); values = @(); unreadable = 0; truncated = $false }
    try {
        $read = Get-ITLocalRegistryValue -SubKey $SubKey -Depth $Depth
        $part.present = [bool]$read.Present
        $part.keys = [string[]]@($read.Keys)
        $part.values = @($read.Values)
        $part.unreadable = [int]$read.Unreadable
        $part.truncated = [bool]$read.Truncated
    }
    catch {
        $part.error = Format-ITFoundValue $_.Exception.GetBaseException().Message 500
        $Errors.Add([pscustomobject]@{ part = $part.path; message = $part.error })
    }
    $part
}
