function Get-ITPropertyValue {
    <#
    .SYNOPSIS
        Returns a property of an object, or a key of a dictionary, and nothing when it does not exist.
    .NOTES
        The module runs in strict mode, where reading a missing property is an error. Content from a package (JSON in
        particular) can lack any property, so read it through this function. The name can be such content too (a value
        looked up in a list of known values), so an empty one is a name that does not exist, not an error.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Position = 0)][AllowNull()] $InputObject,
        [Parameter(Mandatory, Position = 1)][AllowEmptyString()][string] $Name
    )
    if ($null -eq $InputObject -or -not $Name) { return }
    if ($InputObject -is [System.Collections.IDictionary]) {
        if ($InputObject.Contains($Name)) { return , $InputObject[$Name] }
        return
    }
    $property = $InputObject.PSObject.Properties[$Name]
    if ($null -ne $property) { , $property.Value }
}
