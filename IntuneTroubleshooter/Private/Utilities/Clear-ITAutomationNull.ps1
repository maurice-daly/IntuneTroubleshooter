function Clear-ITAutomationNull {
    <#
    .SYNOPSIS
        Replaces, in place, every "no value" (AutomationNull) in a result with a real null.
    .DESCRIPTION
        A property, dictionary entry or list element set from an expression that wrote nothing, such as
        $(if ($x) { $y }) with no else, holds AutomationNull rather than null. ConvertTo-Json writes it as null, but
        Export-Clixml writes it as an empty object, so after the PowerShell 7 relaunch (which returns the result through
        CLIXML), or after a user's own Export-Clixml and Import-Clixml, the value comes back as an empty object and is
        saved as {}. Calling this on a result before it is returned removes the cause for every reader.

        Windows PowerShell 5.1 does not let a script tell AutomationNull from null reliably (comparing it by reference
        fails or throws there), so every slot that reads as null is written again as a real null; for a slot that already
        held null this changes nothing. 5.1 also throws when a list that holds AutomationNull is passed to a .NET method,
        so each value waits in the stack inside a one-entry hashtable. Walks note properties, dictionary values and list
        elements, without recursion. Strings and value types are not entered. A result has no cycles; a cycle (or more
        than MaxValues values, 5,000,000 unless the caller says otherwise) stops the walk with an error rather than running
        forever, and the caller decides what to do (the result is still usable as it is).
    .OUTPUTS
        None.
    #>
    [CmdletBinding()]
    [OutputType([void])]
    param([AllowNull()] $InputObject, [int] $MaxValues = 5000000)
    $visited = 0
    $pending = New-Object 'System.Collections.Generic.Stack[object]'
    if ($null -ne $InputObject) { $pending.Push(@{ V = $InputObject }) }
    while ($pending.Count -gt 0) {
        if (++$visited -gt $MaxValues) { throw "The result could not be checked for empty values: it has more than $($MaxValues.ToString('N0', [Globalization.CultureInfo]::InvariantCulture)) values, or a cycle." }
        $item = $pending.Pop().V
        if ($item -is [string] -or $item -is [ValueType]) { continue }
        # Each value is tested where it is read ($null on the left, so a list is not filtered), never through a variable.
        if ($item -is [System.Collections.IDictionary]) {
            foreach ($key in @($item.Keys)) {
                if ($null -eq $item[$key]) { $item[$key] = $null }
                elseif ($item[$key] -isnot [string] -and $item[$key] -isnot [ValueType]) { $pending.Push(@{ V = $item[$key] }) }
            }
            continue
        }
        if ($item -is [System.Collections.IList]) {
            for ($index = 0; $index -lt $item.Count; $index++) {
                if ($null -eq $item[$index]) { $item[$index] = $null }
                elseif ($item[$index] -isnot [string] -and $item[$index] -isnot [ValueType]) { $pending.Push(@{ V = $item[$index] }) }
            }
            continue
        }
        if ($item -is [System.Collections.IEnumerable]) { continue }
        foreach ($property in @($item.PSObject.Properties | Where-Object { $_.MemberType -eq 'NoteProperty' })) {
            if ($null -eq $property.Value) { $property.Value = $null }
            elseif ($property.Value -isnot [string] -and $property.Value -isnot [ValueType]) { $pending.Push(@{ V = $property.Value }) }
        }
    }
}
