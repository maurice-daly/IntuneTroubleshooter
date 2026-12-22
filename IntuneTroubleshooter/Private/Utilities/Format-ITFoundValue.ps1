function Format-ITFoundValue {
    <#
    .SYNOPSIS
        A value found in a file, as text to quote in a note or warning: cut to 100 characters plus '...', so a value
        from a package can never make a note grow without bound.
    .DESCRIPTION
        Readers quote what they found when a value is not recognised ("unrecognised trigger '<value>'"). The value comes
        from the package, so it is cut, as ConvertFrom-ITJson cuts its error messages. Null becomes an empty string.

        This function must not use module state: it also runs in parallel runspaces.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()] $Value, [ValidateRange(1, 10000)][int] $MaxLength = 100)
    if ($null -eq $Value) { return '' }
    $text = [string]$Value
    if ($text.Length -gt $MaxLength) { $text = $text.Substring(0, $MaxLength) + '...' }
    $text
}
