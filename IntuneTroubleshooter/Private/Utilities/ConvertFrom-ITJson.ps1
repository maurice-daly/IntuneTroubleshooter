function ConvertFrom-ITJson {
    <#
    .SYNOPSIS
        Converts JSON text to objects, giving on PowerShell 7 what Windows PowerShell 5.1 gives.
    .DESCRIPTION
        On Windows PowerShell 5.1 this is ConvertFrom-Json, and what it returns is the reference. ConvertFrom-Json in
        PowerShell 7 differs from it (it turns strings that look like dates into DateTime values, gives numbers other
        types, and accepts comments and repeated names), so on PowerShell 7 the JSON is read token by token with
        Newtonsoft.Json, which ships with PowerShell 7, and built here as 5.1 builds it:
        - Strings stay text. The one exception is a value written exactly as "\/Date(<milliseconds>)\/", which may have a
          time zone suffix that is ignored, the form 5.1 ConvertTo-Json writes for a date: it becomes a UTC DateTime.
          Written without the backslashes, "/Date(...)/", it stays text.
        - Numbers get the type 5.1 gives them (ConvertFrom-ITJsonNumber): [int], [long], [decimal] or [double].
        - Objects become PSCustomObject and arrays object[]. A name repeated in one object keeps the place of the first
          and the value of the last; names that differ only by case are an error.
        - Comments, a comma before a closing bracket, undefined, constructors and nesting deeper than 101 are errors.
        That covers JSON as the standard (RFC 8259) defines it, with one exception at the bottom of the [double] range
        (the last item below). Outside the standard the editions mostly agree: both read single-quoted strings, unquoted
        names and numbers such as .5, 00, 007, 010 and -01.5, and refuse the other faults tried. These are the
        differences known from probing both editions; the list is not proven complete:
        - 5.1 reads +5 as 5 and 08 as 8; PowerShell 7 refuses both.
        - 5.1 reads a leading zero before a fraction or an exponent: 01.5 as [decimal] 1.5, 01e2 as [double] 100.
          PowerShell 7 refuses both, although it reads -01.5 as -1.5.
        - 5.1 reads arrays nested exactly 102 deep when the innermost one is empty (it does not count that one);
          PowerShell 7 refuses them. Both refuse 102 with a value inside, and anything deeper.
        - Below the smallest [double] (about 4.94e-324), .NET Framework does not round to nearest:
          2.4703282292062327e-324 is 4.94e-324 in 5.1 and 0 in PowerShell 7, which rounds as the standard says.
        Error messages differ. The collector and Windows write standard JSON, and none of these forms.

        An error message is cut to its first 300 characters plus '...' (at most 303 in all), on either edition, so text
        that cannot be read cannot make an error grow with it: .NET Framework ends its message with the whole text read
        ('<message> (<position>): <text>'), which is left out, and other messages can quote a name, a number or a path of
        names from the text.
        The error is a new one, without the parser's exception inside, because callers report the innermost message.

        This function must not use module state: it also runs in parallel runspaces.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyString()][string] $Text)

    $fail = {
        param([System.Exception] $Exception, [switch] $Framework)
        $message = $Exception.GetBaseException().Message
        if ($Framework) {
            $match = [regex]::Match($message, '^(.*?\(\d+\)): ', [System.Text.RegularExpressions.RegexOptions]::Singleline)
            if ($match.Success) { $message = $match.Groups[1].Value }
        }
        if ($message.Length -gt 300) { $message = $message.Substring(0, 300) + '...' }
        throw (New-Object System.FormatException $message)
    }

    $Text = $Text.TrimStart([char]0xFEFF)
    if ([string]::IsNullOrWhiteSpace($Text)) { return $null }
    if ($PSVersionTable.PSEdition -ne 'Core') {
        try { return , ($Text | ConvertFrom-Json -ErrorAction Stop) }
        catch { & $fail $_.Exception -Framework }
    }

    # Loads Newtonsoft.Json if PowerShell has not yet needed it.
    if (-not ('Newtonsoft.Json.JsonTextReader' -as [type])) { $null = '{}' | ConvertFrom-Json }
    $reader = New-Object Newtonsoft.Json.JsonTextReader((New-Object System.IO.StringReader($Text)))
    $reader.DateParseHandling = [Newtonsoft.Json.DateParseHandling]::None
    # Every number 5.1 reads is read here as a double; the type is then chosen from the number's text.
    $reader.FloatParseHandling = [Newtonsoft.Json.FloatParseHandling]::Double
    # Windows PowerShell 5.1 refuses JSON nested deeper than this.
    $reader.MaxDepth = 101

    # Some checks need a token's text, which the reader does not give. It is found from where the token ends: the line
    # number and position the reader reports, and where each line starts (worked out once, when first needed, with line
    # ends counted as the reader counts them). A number's text starts after the white space or punctuation before it.
    # $findEnd is dot-sourced, so the line starts it works out are kept for the next token.
    $lineStarts = $null
    $findEnd = {
        if ($null -eq $lineStarts) { $lineStarts = [int[]]@(0; foreach ($match in [regex]::Matches($Text, '\r\n|\r|\n')) { $match.Index + $match.Length }) }
        $lineStarts[$reader.LineNumber - 1] + $reader.LinePosition
    }
    $beforeNumber = [char[]]@(',', ':', '[', '{', ' ', "`t", "`n", "`v", "`f", "`r", [char]0x85, [char]0xA0, [char]0x1680, [char]0x2000,
        [char]0x2001, [char]0x2002, [char]0x2003, [char]0x2004, [char]0x2005, [char]0x2006, [char]0x2007, [char]0x2008, [char]0x2009,
        [char]0x200A, [char]0x2028, [char]0x2029, [char]0x202F, [char]0x205F, [char]0x3000)
    # The checks run only when the text could need them, so most documents never need a token's text except a
    # fractional number's.
    $checkDates = $Text.Contains('\/Date(')
    $checkCommas = [regex]::IsMatch($Text, ',\s*[\]}]')
    $checkLeadingZero = [regex]::IsMatch($Text, '(?:^|[\[,:])\s*-?0[0-9xX]')

    # The open object or array is $properties (ordered, with the pending property name in $name) or $items (a list);
    # the ones around it are kept in arrays indexed by depth. A token then costs one .NET method call, Read(), plus
    # Add() for an array item and Contains() for a property (see ADR-0005): no stack methods, and no object per level.
    $savedProperties = New-Object object[] 128
    $savedItems = New-Object object[] 128
    $savedNames = New-Object object[] 128
    $depth = -1
    $properties = $null
    $items = $null
    $name = $null
    $root = $null
    $done = $false
    # Token types as numbers, compared with -eq: cheaper than a switch that evaluates [type]::Member for every case.
    $tokenPropertyName = [int][Newtonsoft.Json.JsonToken]::PropertyName
    $tokenString = [int][Newtonsoft.Json.JsonToken]::String
    $tokenInteger = [int][Newtonsoft.Json.JsonToken]::Integer
    $tokenStartObject = [int][Newtonsoft.Json.JsonToken]::StartObject
    $tokenEndObject = [int][Newtonsoft.Json.JsonToken]::EndObject
    $tokenStartArray = [int][Newtonsoft.Json.JsonToken]::StartArray
    $tokenEndArray = [int][Newtonsoft.Json.JsonToken]::EndArray
    $tokenFloat = [int][Newtonsoft.Json.JsonToken]::Float
    $tokenComment = [int][Newtonsoft.Json.JsonToken]::Comment
    $tokenUndefined = [int][Newtonsoft.Json.JsonToken]::Undefined
    $tokenStartConstructor = [int][Newtonsoft.Json.JsonToken]::StartConstructor
    try {
        while ($reader.Read()) {
            $token = [int]$reader.TokenType
            if ($done) { throw 'Additional text found after the JSON value.' }
            # The commonest tokens first.
            if ($token -eq $tokenPropertyName) { $name = [string]$reader.Value; continue }
            if ($token -eq $tokenString) {
                $value = $reader.Value
                if ($checkDates -and $value -match '(?-i)^/Date\((-?[0-9]+)(?:[a-zA-Z]|[+-][0-9]{4})?\)/\z') {
                    # Only the form with backslashes, which the reader has removed from the value, is a date in 5.1.
                    $tokenEnd = . $findEnd
                    $written = '"\' + $value.Substring(0, $value.Length - 1) + '\/"'
                    $milliseconds = [long]0
                    if ($tokenEnd -ge $written.Length -and $Text.Substring($tokenEnd - $written.Length, $written.Length) -ceq $written -and
                        [long]::TryParse($Matches[1], [ref] $milliseconds)) {
                        $value = ConvertFrom-ITJsonDate -Milliseconds $milliseconds
                    }
                }
            }
            elseif ($token -eq $tokenInteger) {
                $value = $reader.Value
                if ($checkLeadingZero) {
                    # The reader takes 010 as octal and 0x10 as hexadecimal; 5.1 reads 010 as ten and refuses 0x10.
                    $tokenEnd = . $findEnd
                    $start = $Text.LastIndexOfAny($beforeNumber, $tokenEnd - 1) + 1
                    $written = $Text.Substring($start, $tokenEnd - $start)
                    if ($written -match '^-?0[0-9xX]') { $value = ConvertFrom-ITJsonNumber -Text $written }
                }
                if ($value -is [System.Numerics.BigInteger]) { $value = ConvertFrom-ITJsonNumber -Text ([string]$value) }
                elseif ($value -is [long] -and $value -ge [int]::MinValue -and $value -le [int]::MaxValue) { $value = [int]$value }
            }
            elseif ($token -eq $tokenStartObject -or $token -eq $tokenStartArray) {
                if ($depth -ge 0) { $savedProperties[$depth] = $properties; $savedItems[$depth] = $items; $savedNames[$depth] = $name }
                $depth++
                $name = $null
                if ($token -eq $tokenStartObject) { $properties = [ordered]@{}; $items = $null }
                else { $properties = $null; $items = New-Object 'System.Collections.Generic.List[object]' }
                continue
            }
            elseif ($token -eq $tokenEndObject -or $token -eq $tokenEndArray) {
                if ($checkCommas) {
                    $tokenEnd = . $findEnd
                    $at = $tokenEnd - 2
                    while ($at -ge 0 -and [char]::IsWhiteSpace($Text[$at])) { $at-- }
                    if ($at -ge 0 -and $Text[$at] -eq [char]',') { throw 'The JSON has a comma before a closing bracket.' }
                }
                if ($null -ne $items) { $value = $items.ToArray() } else { $value = [pscustomobject]$properties }
                $depth--
                if ($depth -ge 0) { $properties = $savedProperties[$depth]; $items = $savedItems[$depth]; $name = $savedNames[$depth] }
            }
            elseif ($token -eq $tokenFloat) {
                $tokenEnd = . $findEnd
                $start = $Text.LastIndexOfAny($beforeNumber, $tokenEnd - 1) + 1
                $value = ConvertFrom-ITJsonNumber -Text $Text.Substring($start, $tokenEnd - $start)
            }
            elseif ($token -eq $tokenComment) { throw 'JSON does not allow comments.' }
            elseif ($token -eq $tokenUndefined) { throw 'undefined is not a JSON value.' }
            elseif ($token -eq $tokenStartConstructor) { throw 'A constructor is not a JSON value.' }
            else { $value = $reader.Value }

            # A complete value: the document itself, an array item, or a property's value.
            if ($depth -lt 0) { $root = $value; $done = $true; continue }
            if ($null -ne $items) { $items.Add($value); continue }
            if ($properties.Contains($name)) {
                # A repeated name: 5.1 keeps the place of the first and the value of the last, and refuses names that
                # differ only by case. The check must come first: replacing the value also replaces the name's case.
                # PSBase, because a property named Keys would otherwise be read instead of the dictionary's keys.
                $repeated = $false
                foreach ($existing in $properties.PSBase.Keys) { if ($existing -ceq $name) { $repeated = $true } }
                if (-not $repeated) { throw "The JSON has property names that differ only by case ('$name')." }
            }
            $properties[$name] = $value
        }
    }
    catch { & $fail $_.Exception }
    finally { $reader.Close() }
    if (-not $done) { throw 'The JSON text ended before the value was complete.' }
    , $root
}

function ConvertFrom-ITJsonNumber {
    <#
    .SYNOPSIS
        Converts the text of a JSON number to the value Windows PowerShell 5.1 ConvertFrom-Json gives it.
    .DESCRIPTION
        As 5.1 does: a number without an exponent becomes [int] when it is whole and fits, then [long], then [decimal].
        Anything else becomes [double]: a number with an exponent (1e3), one beyond the range of [decimal], NaN and
        Infinity. A number beyond the range of [double] is an error, as in 5.1 (.NET Core would read it as infinity).

        This function must not use module state: it also runs in parallel runspaces.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string] $Text)
    $invariant = [System.Globalization.CultureInfo]::InvariantCulture
    if ($Text.IndexOf([char]'e') -lt 0 -and $Text.IndexOf([char]'E') -lt 0) {
        if ($Text.IndexOf([char]'.') -lt 0) {
            $int = 0
            if ([int]::TryParse($Text, [System.Globalization.NumberStyles]::Integer, $invariant, [ref] $int)) { return $int }
            $long = [long]0
            if ([long]::TryParse($Text, [System.Globalization.NumberStyles]::Integer, $invariant, [ref] $long)) { return $long }
        }
        $decimal = [decimal]0
        if ([decimal]::TryParse($Text, [System.Globalization.NumberStyles]::Number, $invariant, [ref] $decimal)) { return $decimal }
    }
    $double = [double]0
    if ([double]::TryParse($Text, [System.Globalization.NumberStyles]::Float, $invariant, [ref] $double) -and
        -not ([double]::IsInfinity($double) -and $Text.IndexOf('Infinity', [System.StringComparison]::Ordinal) -lt 0)) {
        return $double
    }
    throw "'$Text' is not a number JSON can hold."
}

function ConvertFrom-ITJsonDate {
    <#
    .SYNOPSIS
        The UTC DateTime that Windows PowerShell 5.1 ConvertFrom-Json makes of "\/Date(<milliseconds>)\/".
    .DESCRIPTION
        Milliseconds since 1 January 1970 UTC, computed as .NET Framework computes them: in 64-bit arithmetic that
        wraps around rather than failing, and an error when the result is not a valid DateTime.

        This function must not use module state: it also runs in parallel runspaces.
    #>
    [CmdletBinding()]
    [OutputType([datetime])]
    param([Parameter(Mandatory)][long] $Milliseconds)
    $range = [System.Numerics.BigInteger]::Pow(2, 64)
    $ticks = ([System.Numerics.BigInteger]$Milliseconds * 10000 + 621355968000000000) % $range
    if ($ticks -lt 0) { $ticks += $range }
    if ($ticks -ge [System.Numerics.BigInteger]::Pow(2, 63)) { $ticks -= $range }
    New-Object DateTime ([long]$ticks), ([System.DateTimeKind]::Utc)
}

function Get-ITJsonArray {
    <#
    .SYNOPSIS
        Returns a JSON array value as written, or the array inside {"value": [...], "Count": n}.
    .DESCRIPTION
        Windows PowerShell 5.1 ConvertTo-Json writes an array that has been through the pipeline as an object with value
        and Count properties. Files written by scripts that run in 5.1, such as the Autopilot collector, may hold arrays
        in either form.
    #>
    [CmdletBinding()]
    param([AllowNull()] $Value)
    if ($Value -is [System.Management.Automation.PSCustomObject]) {
        $names = @(foreach ($property in $Value.PSObject.Properties) { $property.Name })
        if ($names.Count -eq 2 -and $names -contains 'value' -and $names -contains 'Count') { return , $Value.value }
    }
    , $Value
}
