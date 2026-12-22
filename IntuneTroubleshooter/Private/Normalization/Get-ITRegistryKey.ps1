function ConvertTo-ITRegistryPath {
    <#
    .SYNOPSIS
        Writes a registry path the way parsed registries store it: short root (HKLM, HKCU, HKU, HKCR, HKCC), backslashes,
        no trailing backslash.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][string] $Path)
    $text = $Path.Trim().Replace('/', '\').TrimEnd('\')
    if ($text.StartsWith('Registry::', [System.StringComparison]::OrdinalIgnoreCase)) { $text = $text.Substring(10) }
    $slash = $text.IndexOf([char]'\')
    $root = $(if ($slash -ge 0) { $text.Substring(0, $slash) } else { $text })
    $short = switch ($root.TrimEnd(':').ToUpperInvariant()) {
        { $_ -in 'HKEY_LOCAL_MACHINE', 'HKLM' } { 'HKLM'; break }
        { $_ -in 'HKEY_CURRENT_USER', 'HKCU' } { 'HKCU'; break }
        { $_ -in 'HKEY_USERS', 'HKU' } { 'HKU'; break }
        { $_ -in 'HKEY_CLASSES_ROOT', 'HKCR' } { 'HKCR'; break }
        { $_ -in 'HKEY_CURRENT_CONFIG', 'HKCC' } { 'HKCC'; break }
        default { $root }
    }
    $short + $text.Substring($root.Length)
}

function Get-ITRegistryKey {
    <#
    .SYNOPSIS
        Returns a key from a parsed registry, and with -Recurse every key below it too.
    .DESCRIPTION
        Accepts full or short root names (HKEY_LOCAL_MACHINE or HKLM). Returns nothing when the key is not in the
        registry. Keys are IntuneTroubleshooter.RegistryKey objects with Path and Values (name to
        IntuneTroubleshooter.RegistryValue; the default value has the name '').
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowNull()] $Registry,
        [Parameter(Mandatory)][string] $Path,
        [switch] $Recurse
    )
    if ($null -eq $Registry -or $null -eq $Registry.Keys) { return }
    $normalised = ConvertTo-ITRegistryPath -Path $Path
    $key = $null
    if ($Registry.Keys.TryGetValue($normalised, [ref] $key)) { $key }
    if ($Recurse) {
        $prefix = $normalised + '\'
        foreach ($entry in $Registry.Keys.GetEnumerator()) {
            if ($entry.Key.StartsWith($prefix, [System.StringComparison]::OrdinalIgnoreCase)) { $entry.Value }
        }
    }
}

function Get-ITRegistryValue {
    <#
    .SYNOPSIS
        Returns one value's data from a parsed registry, or nothing when the key or value is missing.
    .PARAMETER Name
        The value name; '' for the default value.
    .PARAMETER Detailed
        Return the IntuneTroubleshooter.RegistryValue (Name, Type, Data) instead of the data alone.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowNull()] $Registry,
        [Parameter(Mandatory)][string] $Path,
        [Parameter(Mandatory)][AllowEmptyString()][string] $Name,
        [switch] $Detailed
    )
    $key = Get-ITRegistryKey -Registry $Registry -Path $Path
    if ($null -eq $key) { return }
    $value = $null
    if (-not $key.Values.TryGetValue($Name, [ref] $value)) { return }
    if ($Detailed) { return $value }
    , $value.Data
}
