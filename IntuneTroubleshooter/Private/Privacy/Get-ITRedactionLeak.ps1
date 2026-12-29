function Get-ITRedactionLeak {
    <#
    .SYNOPSIS
        Looks in a text that is about to be written for anything a redacted report must not hold.
    .DESCRIPTION
        The strings of the JSON text are read back as a reader would get them, and each one that was not checked before is
        checked with the rules that made the redaction. The names that stand for one device alone (its name, its serial
        number) are also looked for in the text as it is, whatever is around them.
    .PARAMETER Json
        JSON text as ConvertTo-ITAnalysisJson writes it.
    .OUTPUTS
        Nothing when the text can be written; otherwise the class of the first value found. Never the value.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][hashtable] $Map, [Parameter(Mandatory)][string] $Json)
    foreach ($known in $Map.Known.Values) {
        if ($known.Class -in 'user', 'person' -or $known.Value.Length -lt 8 -or $known.Value -notmatch '\d' -or (Test-ITPseudonym -Map $Map -Value $known.Value)) { continue }
        if ($Json.IndexOf($known.Value, [StringComparison]::OrdinalIgnoreCase) -ge 0) { return $known.Class }
    }
    # The escapes of the writer, undone on the whole text at once. U+FDD3 and U+FDD4 hold an escaped backslash and quote.
    $text = $Json.Replace('\\', [string][char]0xFDD3).Replace('\"', [string][char]0xFDD4).Replace('"', [string][char]0xFDD2)
    $text = $text.Replace('\n', "`n").Replace('\r', "`r").Replace('\t', "`t").Replace('\b', "`b").Replace('\f', "`f")
    $text = $text.Replace('\u0026', '&').Replace('\u0027', "'").Replace('\u003c', '<').Replace('\u003e', '>')
    if ($text.IndexOf('\u', [StringComparison]::Ordinal) -ge 0) {
        $text = [regex]::Replace($text, '\\u([0-9a-f]{4})', { param($match) [string][char][Convert]::ToInt32($match.Groups[1].Value, 16) })
    }
    $text = $text.Replace([string][char]0xFDD3, '\').Replace([string][char]0xFDD4, '"')
    $strings = [System.Collections.Generic.HashSet[string]]::new([string[]]$text.Split([char]0xFDD2), [System.StringComparer]::Ordinal)
    $strings.ExceptWith($Map.Checked)
    if (-not $strings.Count) { return }
    $leak = Find-ITPrivateText -Map $Map -Texts ([string[]]@($strings))
    if ($null -ne $leak) { return $leak.Class }
    $Map.Checked.UnionWith($strings)
}

function Assert-ITRedacted {
    <#
    .SYNOPSIS
        Stops with an error when a text that is about to be written still holds something to redact, or cannot be checked.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable] $Map, [Parameter(Mandatory)][string] $Json)
    $class = $null
    $problem = $null
    try { $class = Get-ITRedactionLeak -Map $Map -Json $Json }
    # The message can quote the text that was checked, so only the type of the error is told.
    catch { $problem = $_.Exception.GetBaseException().GetType().Name }
    if ($problem) { throw (New-ITReportException -Message "Nothing was written: the finished text could not be checked for values that must not be in it ($problem)." -ErrorId 'RedactionFailed' -Category SecurityError) }
    if ($class) { throw (New-ITReportException -Message "Nothing was written: a value of the class '$class' was still found in the finished text of the file. The value itself is not shown here." -ErrorId 'RedactionFailed' -Category SecurityError) }
}

function ConvertTo-ITRedactedText {
    <#
    .SYNOPSIS
        Redacts a text that is not part of the result, with the tokens of its redaction.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][hashtable] $Map, [Parameter(Mandatory)][string] $Text)
    Expand-ITPseudonymMark -Map $Map -Text (ConvertTo-ITPseudonymText -Map $Map -Text $Text)
}

function Find-ITPrivateText {
    <#
    .SYNOPSIS
        Checks texts with the rules that made the redaction.
    .OUTPUTS
        Nothing, or an object with Class and Number: the first leak, and which of the texts holds it.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable] $Map, [Parameter(Mandatory)][AllowEmptyCollection()][AllowEmptyString()][string[]] $Texts)
    if (-not $Texts.Count) { return }
    $text = $Texts -join [string][char]0xFDD2
    $leaks = [System.Collections.Generic.List[object]]::new()
    $Map.Check = $true
    try { $null = ConvertTo-ITPseudonymText -Map $Map -Text $text -Leaks $leaks }
    finally { $Map.Check = $false }
    if (-not $leaks.Count) { return }
    [pscustomobject]@{ Class = $leaks[0].Class; Number = $text.Substring(0, $leaks[0].Index).Split([char]0xFDD2).Count - 1 }
}

function Get-ITSetLeak {
    <#
    .SYNOPSIS
        Checks every text of the redacted copy, and the fields of a class once more as fields.
    .OUTPUTS
        Nothing, or an object with Class and Place: the first leak, and the path of the property that holds it.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable] $Map, [Parameter(Mandatory)][hashtable] $Set, [string[]] $KeyTexts = @())
    $places = [System.Collections.Generic.Dictionary[string, int]]::new([System.StringComparer]::Ordinal)
    $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    $Map.Check = $true
    try {
        for ($slot = 0; $slot -lt $Set.Owners.Count; $slot++) {
            $owner = $Set.Owners[$slot]
            $value = $owner[$Set.Keys[$slot]]
            if ($null -eq $value) { continue }
            $place = $Set.Places[$slot]
            if (-not $places.ContainsKey($value)) { $places[$value] = $place }
            $class = $Set.PlaceClasses[$place]
            if (-not $class -or -not (Test-ITWholeField $class) -or -not $seen.Add("$place|$value")) { continue }
            if ($null -ne (Get-ITFieldPseudonym -Map $Map -Class $class -Value $value)) { return [pscustomobject]@{ Class = $(if ($class -match '^setting:(\d+)$') { $Map.Catalog.Settings[[int]$Matches[1]].Class } else { $class }); Place = (Get-ITSafePlace -Map $Map -Place $Set.PlaceNames[$place]) } }
        }
    }
    finally { $Map.Check = $false }
    $texts = [string[]]@($places.Keys)
    $leak = Find-ITPrivateText -Map $Map -Texts ([string[]]@($texts + $KeyTexts))
    if ($null -ne $leak) {
        return [pscustomobject]@{ Class = $leak.Class; Place = $(if ($leak.Number -lt $texts.Count) { Get-ITSafePlace -Map $Map -Place $Set.PlaceNames[$places[$texts[$leak.Number]]] } else { 'the name of a property' }) }
    }
    $Map.Checked.UnionWith($texts)
    $Map.Checked.UnionWith([string[]]@($KeyTexts))
}

function Get-ITSafePlace {
    <#
    .SYNOPSIS
        A place as an error may show it: a step that is a known name, or is not the plain name of a property, is left out.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][hashtable] $Map, [Parameter(Mandatory)][AllowEmptyString()][string] $Place)
    @(foreach ($step in [regex]::Replace($Place, '\{=\d+\}', '').Split('.')) {
            if ($step -match '^[A-Za-z][A-Za-z0-9]*(?:\{\w+\})?$' -and -not $Map.Known.ContainsKey($step)) { $step } else { '(...)' }
        }) -join '.'
}
