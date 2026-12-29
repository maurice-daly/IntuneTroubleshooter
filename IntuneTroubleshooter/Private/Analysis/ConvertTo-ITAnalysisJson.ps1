function ConvertTo-ITAnalysisJson {
    <#
    .SYNOPSIS
        Writes an analysis result (or any part of it) as JSON that is byte for byte the same in Windows PowerShell 5.1
        and PowerShell 7.
    .DESCRIPTION
        ConvertTo-Json differs between the editions (escaping, date format, depth handling), so the result is written
        here: properties of objects and ordered dictionaries in their own order, hashtable keys in ordinal order, dates
        as ISO 8601 UTC ('o'), numbers in the invariant culture, strings with the escapes RFC 8259 requires plus
        '<', '>', '&' and the apostrophe (so the JSON can sit inside HTML). Nesting deeper than -Depth is written as the
        text of the value and counted in a warning.

        -ExcludeProperty leaves top-level properties out (Run, to compare runs).

        The writer walks the value with its own stack instead of calling itself: a function call per value costs more
        than everything else per value in Windows PowerShell 5.1, and results hold hundreds of thousands of values.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)][AllowNull()] $InputObject,
        [int] $Depth = 40,
        [string[]] $ExcludeProperty = @(),
        [switch] $Compress
    )
    $culture = [Globalization.CultureInfo]::InvariantCulture
    $needsEscape = New-Object System.Text.RegularExpressions.Regex ('[\x00-\x1f"\\&''<>\x7f-\x9f\u2028\u2029]', [System.Text.RegularExpressions.RegexOptions]::CultureInvariant)
    $indent = -not $Compress
    $separator = $(if ($indent) { ': ' } else { ':' })
    $padding = [System.Collections.Generic.List[string]]::new()
    $builder = New-Object System.Text.StringBuilder 65536
    $truncated = 0
    $notFinite = 0
    # A frame is [object[]]: 0 names (or $null for an array), 1 values, 2 next index, 3 depth.
    $stack = New-Object 'System.Collections.Generic.Stack[object]'
    $pending = $InputObject
    $pendingDepth = 0
    $hasPending = $true
    while ($true) {
        if ($hasPending) {
            $hasPending = $false
            $value = $pending
            $level = $pendingDepth
            if ($null -eq $value) { $null = $builder.Append('null') }
            elseif ($value -is [string]) {
                if ($needsEscape.IsMatch($value)) { Write-ITJsonEscaped -Builder $builder -Text $value }
                else { $null = $builder.Append('"').Append($value).Append('"') }
            }
            elseif ($value -is [bool]) { $null = $builder.Append($(if ($value) { 'true' } else { 'false' })) }
            elseif ($value -is [int] -or $value -is [long] -or $value -is [decimal] -or $value -is [int16] -or $value -is [byte] -or $value -is [uint32] -or $value -is [uint64] -or $value -is [uint16] -or $value -is [sbyte]) {
                $null = $builder.Append(([IFormattable]$value).ToString($null, $culture))
            }
            elseif ($value -is [double] -or $value -is [single]) {
                # JSON has no way to write these: null, counted in a warning so that the change is never silent.
                if ([double]::IsNaN([double]$value) -or [double]::IsInfinity([double]$value)) { $notFinite++; $null = $builder.Append('null') }
                else { $null = $builder.Append(([double]$value).ToString('R', $culture)) }
            }
            elseif ($value -is [datetime]) {
                $utc = $(if ($value.Kind -eq [DateTimeKind]::Local) { $value.ToUniversalTime() } else { [datetime]::SpecifyKind($value, [DateTimeKind]::Utc) })
                $null = $builder.Append('"').Append($utc.ToString('o', $culture)).Append('"')
            }
            elseif ($value -is [datetimeoffset]) { $null = $builder.Append('"').Append($value.UtcDateTime.ToString('o', $culture)).Append('"') }
            elseif ($value -is [char] -or $value -is [guid] -or $value -is [enum] -or $value -is [uri] -or $value -is [version] -or $value -is [timespan] -or $value -is [scriptblock]) {
                $text = $(if ($value -is [timespan]) { $value.ToString('c', $culture) } elseif ($value -is [scriptblock]) { '[scriptblock]' } else { [string]$value })
                Write-ITJsonEscaped -Builder $builder -Text $text
            }
            elseif ($level -ge $Depth) {
                $truncated++
                Write-ITJsonEscaped -Builder $builder -Text ([string]$value)
            }
            else {
                $names = $null
                $values = $null
                $isObject = $true
                if ($value -is [hashtable]) {
                    $keys = [object[]]@($value.Keys)
                    $names = [string[]]@(foreach ($key in $keys) { [string]$key })
                    if ($keys.Count -gt 1) { [Array]::Sort([Array]$names, [Array]$keys, [System.Collections.IComparer][System.StringComparer]::Ordinal) }
                    $values = [object[]]@(foreach ($key in $keys) { , $value[$key] })
                }
                elseif ($value -is [System.Collections.IDictionary]) {
                    # Ordered dictionaries keep their order. Entries, not the indexer: an [int] key would be read as a position.
                    $nameList = [System.Collections.Generic.List[string]]::new()
                    $valueList = [System.Collections.Generic.List[object]]::new()
                    foreach ($entry in $value.GetEnumerator()) { $nameList.Add([string]$entry.Key); $valueList.Add($entry.Value) }
                    $names = $nameList.ToArray()
                    $values = $valueList.ToArray()
                }
                elseif ($value -is [System.Collections.IEnumerable]) {
                    $isObject = $false
                    $values = [object[]]@(foreach ($item in $value) { , $item })
                }
                else {
                    $nameList = [System.Collections.Generic.List[string]]::new()
                    $valueList = [System.Collections.Generic.List[object]]::new()
                    foreach ($property in $value.PSObject.Properties) {
                        if ($property.MemberType -ne 'NoteProperty' -and $property.MemberType -ne 'Property') { continue }
                        if ($level -eq 0 -and $ExcludeProperty -contains $property.Name) { continue }
                        $propertyValue = $null
                        try { $propertyValue = $property.Value } catch { $propertyValue = "[could not be read: $($_.Exception.GetBaseException().Message)]" }
                        $nameList.Add($property.Name)
                        $valueList.Add($propertyValue)
                    }
                    $names = $nameList.ToArray()
                    $values = $valueList.ToArray()
                }
                if ($values.Count -eq 0) { $null = $builder.Append($(if ($isObject) { '{}' } else { '[]' })) }
                else {
                    $null = $builder.Append($(if ($isObject) { '{' } else { '[' }))
                    $frame = New-Object 'object[]' 4
                    # Assigned, not through $(...): that would unwrap a one-name array to its string, whose characters
                    # would then be read as the names.
                    if ($isObject) { $frame[0] = $names } else { $frame[0] = $null }
                    $frame[1] = $values
                    $frame[2] = 0
                    $frame[3] = $level
                    $stack.Push($frame)
                }
            }
        }
        if ($stack.Count -eq 0) { break }
        $frame = $stack.Peek()
        $index = [int]$frame[2]
        $frameDepth = [int]$frame[3]
        $frameValues = $frame[1]
        while ($padding.Count -le $frameDepth + 1) { $padding.Add("`n" + ('  ' * $padding.Count)) }
        if ($index -ge $frameValues.Count) {
            $null = $stack.Pop()
            if ($indent) { $null = $builder.Append($padding[$frameDepth]) }
            $null = $builder.Append($(if ($null -ne $frame[0]) { '}' } else { ']' }))
            continue
        }
        if ($index -gt 0) { $null = $builder.Append(',') }
        if ($indent) { $null = $builder.Append($padding[$frameDepth + 1]) }
        if ($null -ne $frame[0]) {
            $name = $frame[0][$index]
            if ($needsEscape.IsMatch($name)) { Write-ITJsonEscaped -Builder $builder -Text $name }
            else { $null = $builder.Append('"').Append($name).Append('"') }
            $null = $builder.Append($separator)
        }
        $pending = $frameValues[$index]
        $pendingDepth = $frameDepth + 1
        $hasPending = $true
        $frame[2] = $index + 1
    }
    if ($truncated -gt 0) { Write-Warning "$truncated values were deeper than $Depth levels and were written as text." }
    if ($notFinite -gt 0) { Write-Warning "$notFinite numbers were not finite (NaN or infinity), which JSON cannot hold, and were written as null." }
    $builder.ToString()
}

function Write-ITJsonEscaped {
    <#
    .SYNOPSIS
        Appends a JSON string literal, escaping what RFC 8259 requires and the characters that matter inside HTML.
    #>
    param($Builder, [string] $Text)
    $null = $Builder.Append('"')
    foreach ($character in $Text.ToCharArray()) {
        $code = [int]$character
        if ($code -eq 34) { $null = $Builder.Append('\"') }
        elseif ($code -eq 92) { $null = $Builder.Append('\\') }
        elseif ($code -eq 8) { $null = $Builder.Append('\b') }
        elseif ($code -eq 12) { $null = $Builder.Append('\f') }
        elseif ($code -eq 10) { $null = $Builder.Append('\n') }
        elseif ($code -eq 13) { $null = $Builder.Append('\r') }
        elseif ($code -eq 9) { $null = $Builder.Append('\t') }
        elseif ($code -lt 32 -or $code -eq 38 -or $code -eq 39 -or $code -eq 60 -or $code -eq 62 -or ($code -ge 0x7F -and $code -le 0x9F) -or $code -eq 0x2028 -or $code -eq 0x2029) {
            $null = $Builder.Append('\u').Append($code.ToString('x4'))
        }
        else { $null = $Builder.Append($character) }
    }
    $null = $Builder.Append('"')
}
