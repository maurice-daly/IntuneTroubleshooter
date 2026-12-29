function Copy-ITResultText {
    <#
    .SYNOPSIS
        Copies a result into new objects and lists the place of every text in the copy.
    .DESCRIPTION
        Objects and dictionaries become ordered dictionaries and lists become arrays, so the JSON of the copy is the JSON
        of the result. The result itself is only read. Numbers, dates and truth values are taken over as they are.

        A place is the path of a value without positions in lists ("Findings.Title"), so there are few of them and the
        field rules of Data/Privacy.json are tried once for each. A fact in a list is told apart by its name:
        "Facts.Device{DeviceName}.Value". A setting whose name says that it holds a name to replace is told apart by its rule:
        "Facts.Settings.Settings{=0}.Value" (settings in Data/Privacy.json).
    .OUTPUTS
        A hashtable: Copy; Owners, Keys, TextIndex and Places (one entry for each text in the copy); Texts (the
        different texts); PlaceNames and PlaceClasses (by place); Removed (the dictionaries of facts to take out).
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param([Parameter(Mandatory)] $InputObject, [Parameter(Mandatory)][hashtable] $Map)
    $catalog = $Map.Catalog
    $owners = [System.Collections.Generic.List[object]]::new()
    $keys = [System.Collections.Generic.List[object]]::new()
    $textIndex = [System.Collections.Generic.List[int]]::new()
    $places = [System.Collections.Generic.List[int]]::new()
    $texts = [System.Collections.Generic.List[string]]::new()
    $textNumbers = [System.Collections.Generic.Dictionary[string, int]]::new([System.StringComparer]::Ordinal)
    $placeNames = [System.Collections.Generic.List[string]]::new()
    $placeClasses = [System.Collections.Generic.List[string]]::new()
    $placeNumbers = [System.Collections.Generic.Dictionary[string, int]]::new([System.StringComparer]::Ordinal)
    $removed = [System.Collections.Generic.List[object]]::new()
    $names = [System.Collections.Generic.Dictionary[string, bool]]::new([System.StringComparer]::Ordinal)
    $marks = [regex]'[\uFDD0-\uFDD4]'

    $getPlace = {
        param([string] $Path)
        $number = 0
        if ($placeNumbers.TryGetValue($Path, [ref]$number)) { return $number }
        $class = ''
        $setting = [regex]::Match($Path, '\{=(\d+)\}\.(.+)$')
        if ($setting.Success -and $catalog.Expressions.settingValues.IsMatch($setting.Groups[2].Value)) { $class = "setting:$($setting.Groups[1].Value)" }
        else { foreach ($field in $catalog.Fields) { if ($field.Regex.IsMatch($Path)) { $class = $field.Class; break } } }
        $number = $placeNames.Count
        $placeNames.Add($Path)
        $placeClasses.Add($class)
        $placeNumbers[$Path] = $number
        $number
    }
    # The children of one place by name: joining the path for every value would cost more than the rest of the walk.
    $children = [System.Collections.Generic.Dictionary[string, int]]::new([System.StringComparer]::Ordinal)

    $root = New-Object 'object[]' 1
    $stack = New-Object 'System.Collections.Generic.Stack[object]'
    # A frame: 0 the value, 1 the new owner, 2 the key in it, 3 the place, 4 the depth.
    $stack.Push(@($InputObject, $root, 0, (& $getPlace ''), 0))
    $visited = 0
    $place = 0
    while ($stack.Count -gt 0) {
        $frame = $stack.Pop()
        $value = $frame[0]
        $level = [int]$frame[4]
        if (++$visited -gt 20000000 -or $level -gt 60) { throw 'The result is nested too deeply, holds too many values, or holds itself.' }
        $isObject = $true
        $childNames = $null
        $childValues = $null
        if ($value -is [System.Collections.IDictionary]) {
            $childNames = [System.Collections.Generic.List[string]]::new()
            $childValues = [System.Collections.Generic.List[object]]::new()
            foreach ($entry in $value.GetEnumerator()) { $childNames.Add([string]$entry.Key); $childValues.Add($entry.Value) }
            if ($value -is [hashtable] -and $childNames.Count -gt 1) {
                # The JSON writer sorts the keys of a hashtable; the copy keeps its order, so it is sorted here.
                $sortedNames = $childNames.ToArray()
                $sortedValues = $childValues.ToArray()
                [Array]::Sort([Array]$sortedNames, [Array]$sortedValues, [System.Collections.IComparer][System.StringComparer]::Ordinal)
                $childNames = $sortedNames
                $childValues = $sortedValues
            }
        }
        elseif ($value -is [System.Collections.IEnumerable]) {
            $isObject = $false
            $childValues = [System.Collections.Generic.List[object]]::new()
            foreach ($item in $value) { $childValues.Add($item) }
        }
        else {
            $childNames = [System.Collections.Generic.List[string]]::new()
            $childValues = [System.Collections.Generic.List[object]]::new()
            foreach ($property in $value.PSObject.Properties) {
                if ($property.MemberType -ne 'NoteProperty' -and $property.MemberType -ne 'Property') { continue }
                $childNames.Add($property.Name)
                $childValues.Add($property.Value)
            }
        }
        $count = $childValues.Count
        $parent = [int]$frame[3]
        $copy = $null
        if ($isObject) {
            $copy = New-Object System.Collections.Specialized.OrderedDictionary ($count, [System.StringComparer]::Ordinal)
            $area = [array]::IndexOf([string[]]$childNames, 'Area')
            $setting = $(if ($area -ge 0) { [array]::IndexOf([string[]]$childNames, 'Setting') } else { -1 })
            if ($setting -ge 0 -and $childValues[$area] -is [string] -and $childValues[$setting] -is [string]) {
                $rule = Get-ITSettingRule -Catalog $catalog -Name "$($childValues[$area])/$($childValues[$setting])"
                if ($rule -ge 0) { $parent = & $getPlace "$($placeNames[$parent]){=$rule}" }
            }
            for ($index = 0; $index -lt $count; $index++) {
                if ($childNames[$index] -cne 'Name' -and $childNames[$index] -cne 'Field') { continue }
                $label = $childValues[$index]
                if ($label -is [string] -and $catalog.NamedFacts.Contains($label)) { $parent = & $getPlace "$($placeNames[$parent]){$label}"; break }
            }
            if ($placeClasses[$parent] -eq 'removed') { $removed.Add($copy) }
        }
        else { $copy = New-Object 'object[]' $count }
        $owner = $frame[1]
        $ownerKey = $frame[2]
        $owner[$ownerKey] = $copy

        $deeper = $null
        for ($index = 0; $index -lt $count; $index++) {
            $child = $childValues[$index]
            $key = $index
            $place = $parent
            if ($isObject) {
                $key = $childNames[$index]
                if (-not $names.ContainsKey($key)) { $names[$key] = $true }
                $childKey = "$parent/$key"
                if (-not $children.TryGetValue($childKey, [ref]$place)) {
                    $path = $placeNames[$parent]
                    $place = & $getPlace $(if ($path) { "$path.$key" } else { $key })
                    $children[$childKey] = $place
                }
                $copy.Add($key, $null)
            }
            if ($null -eq $child) { continue }
            if ($child -is [guid] -or $child -is [uri] -or $child -is [version] -or $child -is [char] -or $child -is [enum] -or $child -is [scriptblock]) { $child = [string]$child }
            if ($child -is [string]) {
                if ($child.Length -eq 0) { $copy[$key] = ''; continue }
                $number = 0
                if (-not $textNumbers.TryGetValue($child, [ref]$number)) {
                    $number = $texts.Count
                    $textNumbers[$child] = $number
                    # The marks the redaction works with do not occur in real text; one that does is taken out.
                    $texts.Add($marks.Replace($child, [string][char]0xFFFD))
                }
                $owners.Add($copy)
                $keys.Add($key)
                $textIndex.Add($number)
                $places.Add($place)
                continue
            }
            if ($child -is [ValueType]) { $copy[$key] = $child; continue }
            # A value that was empty before it came back from another process (Repair-ITDeserializedNull).
            if ($child -isnot [System.Collections.IEnumerable] -and $child.PSObject.TypeNames.Count -gt 0 -and $child.PSObject.TypeNames[0] -eq 'Deserialized.System.Management.Automation.PSCustomObject' -and @($child.PSObject.Properties).Count -eq 0) { continue }
            if ($null -eq $deeper) { $deeper = [System.Collections.Generic.List[object]]::new() }
            $deeper.Add(@($child, $copy, $key, $place, ($level + 1)))
        }
        # Last first, so that the stack gives them back in their order: tokens are numbered as the report reads.
        if ($null -ne $deeper) { for ($index = $deeper.Count - 1; $index -ge 0; $index--) { $stack.Push($deeper[$index]) } }
    }
    @{
        Copy         = $root[0]
        Owners       = $owners
        Keys         = $keys
        TextIndex    = $textIndex
        Places       = $places
        Texts        = $texts
        PlaceNames   = $placeNames
        PlaceClasses = $placeClasses
        Removed      = $removed
        Names        = @($names.Keys)
    }
}

function Get-ITSettingRule {
    <#
    .SYNOPSIS
        The number of the rule in Data/Privacy.json (settings) for a setting, or -1. The answer is kept by name.
    .PARAMETER Name
        The area and the setting: "com.apple.wifi.managed/SSID_STR".
    #>
    [CmdletBinding()]
    [OutputType([int])]
    param([Parameter(Mandatory)][hashtable] $Catalog, [Parameter(Mandatory)][string] $Name)
    $number = -1
    if ($Catalog.SettingRules.TryGetValue($Name, [ref]$number)) { return $number }
    $number = -1
    for ($index = 0; $index -lt $Catalog.Settings.Count; $index++) {
        if ($Catalog.Settings[$index].Regex.IsMatch($Name)) { $number = $index; break }
    }
    $Catalog.SettingRules[$Name] = $number
    $number
}
