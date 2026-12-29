function Protect-ITAnalysisResult {
    <#
    .SYNOPSIS
        Makes the redacted copy of an analysis result for files that are read elsewhere (-Redact), and checks it.
    .DESCRIPTION
        The result is only read. In the copy, everything that names a person, a device or the organisation is a token,
        the same one everywhere (docs/adr/0013-security-and-privacy.md; what and how is in Data/Privacy.json), and the
        last property says so: Redacted is true.

        1. Copies the result and lists its texts (Copy-ITResultText).
        2. Collects the values that stand in fields of their own, for example the device name and the accounts.
        3. Replaces them, and everything with the form of an identifier, in all texts (ConvertTo-ITPseudonymText).
        4. Checks the copy with the same rules. A text can hold a name that was only learned further on, so steps 3 and 4
           are done up to three times. When something is still left, this throws.
        Get-ITRedactionLeak then checks each file text before it is written.

        Every failure is thrown as one error that names the class and the place and never a value, not even in the inner
        exception. The caller then writes nothing.
    .OUTPUTS
        An object with Result (the copy) and Map (New-ITPseudonymMap), which must stay in memory.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $InputObject)
    $step = 'reading what to replace'
    try {
        $catalog = Get-ITPrivacyCatalog
        $map = New-ITPseudonymMap -Catalog $catalog
        $before = (Get-ITPropertyValue $InputObject 'Redacted') -is [bool] -and (Get-ITPropertyValue $InputObject 'Redacted')
        $step = 'copying the result'
        $set = Copy-ITResultText -InputObject $InputObject -Map $map
        $step = 'collecting the known names'
        Get-ITIdentifierSet -Map $map -Set $set -RedactedBefore:$before
        $originals = $set.Texts
        $current = [string[]]$originals.ToArray()
        $keyNames = [string[]]@($set.Names | Where-Object { $_ -cnotmatch '^[A-Za-z][A-Za-z0-9]*$' })
        $keyTexts = $keyNames
        $separator = [string][char]0xFDD2
        # What stands in a field of its own, by "place class|text": the number of its text in fieldTexts. Those texts go
        # through the same steps as the others, because a field can hold more than the value its class is about.
        $fieldNumbers = [System.Collections.Generic.Dictionary[string, int]]::new([System.StringComparer]::Ordinal)
        $fieldTexts = [System.Collections.Generic.List[string]]::new()
        $left = $null
        for ($round = 1; $round -le 3; $round++) {
            $step = 'replacing the values'
            for ($slot = 0; $slot -lt $set.Owners.Count; $slot++) {
                $class = $set.PlaceClasses[$set.Places[$slot]]
                if (-not $class -or -not (Test-ITWholeField $class)) { continue }
                $name = "$class|$($set.TextIndex[$slot])"
                $number = -1
                # A field with nothing to replace is asked again: its name can be known by now.
                if ($fieldNumbers.TryGetValue($name, [ref]$number) -and ($number -ge 0 -or $number -eq -1 - $round)) { continue }
                $answer = Get-ITFieldPseudonym -Map $map -Class $class -Value $originals[$set.TextIndex[$slot]]
                if (-not $answer) { $fieldNumbers[$name] = -1 - $round; continue }
                $fieldNumbers[$name] = $fieldTexts.Count
                $fieldTexts.Add($answer)
            }
            $all = [string[]]@($current + $fieldTexts.ToArray() + $keyTexts)
            $text = ConvertTo-ITPseudonymText -Map $map -Text ($all -join $separator)
            $parts = (Expand-ITPseudonymMark -Map $map -Text $text).Split([char]0xFDD2)
            if ($parts.Count -ne $all.Count) { throw 'The redacted texts do not match the texts they were made of.' }
            if ($current.Count) { $current = [string[]]$parts[0..($current.Count - 1)] }
            for ($index = 0; $index -lt $fieldTexts.Count; $index++) { $fieldTexts[$index] = $parts[$current.Count + $index] }
            if ($keyTexts.Count) { $keyTexts = [string[]]$parts[($parts.Count - $keyTexts.Count)..($parts.Count - 1)] }

            $step = 'filling the copy'
            for ($slot = 0; $slot -lt $set.Owners.Count; $slot++) {
                $number = $set.TextIndex[$slot]
                $class = $set.PlaceClasses[$set.Places[$slot]]
                $new = $current[$number]
                $field = -1
                if ($class -and $fieldNumbers.TryGetValue("$class|$number", [ref]$field) -and $field -ge 0) { $new = $fieldTexts[$field] }
                $owner = $set.Owners[$slot]
                $key = $set.Keys[$slot]
                $owner[$key] = $new
            }
            foreach ($fact in $set.Removed) { Clear-ITPrivateFact -Fact $fact -Catalog $catalog }

            $step = 'checking the redacted copy'
            $left = Get-ITSetLeak -Map $map -Set $set -KeyTexts $keyTexts
            if ($null -eq $left) { break }
        }
        if ($null -ne $left) {
            $exception = New-ITReportException -Message "Nothing was written: after redaction, a value of the class '$($left.Class)' was still found in $($left.Place). The value itself is not shown here." -ErrorId 'RedactionFailed' -Category SecurityError
            $exception.Data['ITRedaction'] = $true
            throw $exception
        }
        if ($keyNames.Count) {
            $step = 'renaming keys'
            $renamed = [System.Collections.Generic.Dictionary[string, string]]::new([System.StringComparer]::Ordinal)
            for ($index = 0; $index -lt $keyNames.Count; $index++) { if ($keyNames[$index] -cne $keyTexts[$index]) { $renamed[$keyNames[$index]] = $keyTexts[$index] } }
            if ($renamed.Count) { Rename-ITResultKey -InputObject $set.Copy -Names $renamed }
        }
        $copy = $set.Copy
        if ($copy.Contains('Redacted')) { $copy.Remove('Redacted') }
        $copy.Add('Redacted', $true)
        [pscustomobject]@{ Result = $copy; Map = $map }
    }
    catch {
        if ($_.Exception.Data['ITRedaction']) { throw }
        # The message of the first error can quote the text it failed on, so only its type and line are told.
        $where = "$([System.IO.Path]::GetFileName([string]$_.InvocationInfo.ScriptName)) line $($_.InvocationInfo.ScriptLineNumber)"
        $exception = New-ITReportException -Message "Nothing was written: the redaction stopped while $step ($($_.Exception.GetBaseException().GetType().Name), $where)." -ErrorId 'RedactionFailed' -Category SecurityError
        $exception.Data['ITRedaction'] = $true
        throw $exception
    }
}

function Get-ITIdentifierSet {
    <#
    .SYNOPSIS
        Collects the values to replace from the fields that hold them and from sentences of a known form, and gives each
        its token.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable] $Map, [Parameter(Mandatory)][hashtable] $Set, [switch] $RedactedBefore)
    $catalog = $Map.Catalog
    $joined = $Set.Texts.ToArray() -join [string][char]0xFDD2
    foreach ($match in $catalog.Expressions.tokenForm.Matches($joined)) {
        $null = $Map.Reserved.Add($match.Value)
        if (-not $RedactedBefore) { continue }
        $null = $Map.Allowed.Add($match.Value)
        # Of a SID also the part without its last number, which is what is compared.
        if ($match.Value -match '^(S-1-5-21-0-0-\d+)-\d+$') { $null = $Map.Allowed.Add($Matches[1]) }
    }
    foreach ($name in $Set.Names) { if ($name -cmatch '^[A-Za-z][A-Za-z0-9]*$') { $null = $Map.ReportWords.Add($name) } }

    $byClass = @{}
    $people = [System.Collections.Generic.List[object]]::new()
    $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    for ($slot = 0; $slot -lt $Set.Owners.Count; $slot++) {
        $place = $Set.Places[$slot]
        $number = $Set.TextIndex[$slot]
        if (-not $seen.Add("$place|$number")) { continue }
        $value = $Set.Texts[$number]
        $path = $Set.PlaceNames[$place]
        if ($value.Length -le 60 -and $catalog.Structural.Contains($path.Substring($path.LastIndexOf('.') + 1)) -and $value -match '^[A-Za-z0-9 ._,-]+$') {
            foreach ($word in [regex]::Split($value, '[^A-Za-z0-9]+')) { if ($word) { $null = $Map.ReportWords.Add($word) } }
        }
        $class = $Set.PlaceClasses[$place]
        if (-not $class) { continue }
        if (-not $byClass.ContainsKey($class)) { $byClass[$class] = [System.Collections.Generic.List[string]]::new() }
        $byClass[$class].Add($value)
        if ($class -eq 'person') { $people.Add(@($value, $Set.Owners[$slot])) }
    }
    $guid = '[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}'
    if ($byClass.ContainsKey('keptId')) { foreach ($value in $byClass['keptId']) { foreach ($match in [regex]::Matches($value, $guid)) { $null = $Map.KeptGuids.Add($match.Value) } } }
    # The key of a finding or a flow that is an ID is the ID of an app, a script, a policy or an update.
    if ($byClass.ContainsKey('accountKey')) { foreach ($value in $byClass['accountKey']) { if ($value -match "^$guid$") { $null = $Map.KeptGuids.Add($value) } } }
    if ($byClass.ContainsKey('versionText')) { foreach ($value in $byClass['versionText']) { $null = $Map.AppNames.Add($value.Trim()); foreach ($match in [regex]::Matches($value, '(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])')) { $null = $Map.Versions.Add($match.Value) } } }
    if ($byClass.ContainsKey('version')) { foreach ($value in $byClass['version']) { $null = $Map.Versions.Add($value) } }
    if ($byClass.ContainsKey('identityId')) {
        foreach ($value in $byClass['identityId']) {
            foreach ($match in [regex]::Matches($value, $guid)) {
                if ($catalog.Expressions.keptGuids.IsMatch($match.Value) -or (Test-ITPseudonym -Map $Map -Value $match.Value)) { continue }
                $null = $Map.IdentityGuids.Add($match.Value)
                Add-ITKnownValue -Map $Map -Class 'guid' -Value $match.Value.Replace('-', '') -Mark (Get-ITPseudonym -Map $Map -Class 'guid' -Key $match.Value.ToUpperInvariant())
            }
        }
    }
    # The texts of the few objects that are looked at as a whole.
    $slotsOf = [System.Collections.Generic.Dictionary[object, object]]::new()
    foreach ($owner in @($Set.Removed) + @($people | ForEach-Object { $_[1] })) { $slotsOf[$owner] = [System.Collections.Generic.List[int]]::new() }
    if ($slotsOf.Count) { for ($slot = 0; $slot -lt $Set.Owners.Count; $slot++) { if ($slotsOf.ContainsKey($Set.Owners[$slot])) { $slotsOf[$Set.Owners[$slot]].Add($slot) } } }

    # The hardware hash and the product ID are taken out of their own fields; a copy of one in a text becomes a token.
    foreach ($fact in $Set.Removed) {
        foreach ($slot in $slotsOf[$fact]) {
            if ($Set.Keys[$slot] -cne 'Value') { continue }
            $value = $Set.Texts[$Set.TextIndex[$slot]]
            if ($value.Length -ge 8) { Add-ITKnownValue -Map $Map -Class 'secret' -Value $value -Mark (Get-ITPseudonym -Map $Map -Class 'secret' -Key $value) }
        }
    }

    # A display name gets the number of the account it stands next to.
    foreach ($person in $people) {
        foreach ($slot in $slotsOf[$person[1]]) {
            if ($Set.PlaceClasses[$Set.Places[$slot]] -ne 'user') { continue }
            $account = [regex]::Replace($Set.Texts[$Set.TextIndex[$slot]], '^.*\\|@.*$', '')
            $key = [regex]::Replace($person[0], '[^\p{L}\p{N}]', '')
            if ($account -and $key -and -not $catalog.Expressions.wellKnownAccounts.IsMatch($account) -and -not (Test-ITPseudonym -Map $Map -Value $account) -and -not (Test-ITPseudonym -Map $Map -Value $person[0])) {
                $Map.Accounts[$key] = Get-ITAccountNumber -Map $Map -Value $account
            }
        }
    }
    # A device first: a host whose first name is the device gets the device's token.
    foreach ($class in 'device', 'serial', 'user', 'person', 'organisation', 'host', 'hostText', 'issuer', 'ssid', 'package', 'blockedFile', 'nameTemplate') {
        if (-not $byClass.ContainsKey($class)) { continue }
        foreach ($value in $byClass[$class]) { $null = Get-ITFieldPseudonym -Map $Map -Class $class -Value $value }
    }
    foreach ($class in $byClass.Keys) {
        if (-not $class.StartsWith('setting:', [StringComparison]::Ordinal)) { continue }
        foreach ($value in $byClass[$class]) { $null = Get-ITFieldPseudonym -Map $Map -Class $class -Value $value }
    }

    foreach ($entry in $catalog.TextValues) {
        $regex = Get-ITPrivacyPatternRegex -Catalog $catalog -Entry $entry -TextLength $joined.Length
        foreach ($match in $regex.Matches($joined)) {
            $value = $match.Groups['value'].Value
            if ($entry.class -eq 'keptId') { $null = $Map.KeptGuids.Add($value) }
            elseif ($entry.class -eq 'version') { $null = $Map.Versions.Add($value) }
            else { $null = Resolve-ITPrivateValue -Map $Map -Class $entry.class -Value $value }
        }
    }
}

function Test-ITWholeField {
    <#
    .SYNOPSIS
        Whether a field of a class is replaced by what the class says. The other classes only tell what a value is.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([Parameter(Mandatory)][string] $Class)
    $Class -notin 'keptId', 'version', 'versionText', 'identityId', 'removed'
}

function Get-ITFieldPseudonym {
    <#
    .SYNOPSIS
        What to put in a field of a class, or nothing when the field is redacted like any other text.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][hashtable] $Map, [Parameter(Mandatory)][string] $Class, [Parameter(Mandatory)][string] $Value)
    if ($Class.StartsWith('setting:', [StringComparison]::Ordinal)) { return (Resolve-ITSettingValue -Map $Map -Rule $Map.Catalog.Settings[[int]$Class.Substring(8)] -Value $Value) }
    if ($Class -eq 'nameTemplate') { return (Resolve-ITSettingValue -Map $Map -Rule $Map.Catalog.NameTemplate -Value $Value) }
    if ($Class -ne 'accountKey') { return (Resolve-ITPrivateValue -Map $Map -Class $Class -Value $Value) }
    # The key of an account that has no SID is its name. The same token on both sides keeps the page's links.
    $known = $null
    if ($Map.Known.TryGetValue($Value, [ref]$known) -and $known.Class -in 'user', 'person') { return $known.Mark }
}

function Clear-ITPrivateFact {
    <#
    .SYNOPSIS
        Takes the value out of a fact that is removed from a redacted report, and says so in it.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][System.Collections.IDictionary] $Fact, [Parameter(Mandatory)][hashtable] $Catalog)
    if (-not $Fact.Contains('Value') -or -not $Fact['Value']) { return }
    $Fact['Value'] = $null
    if ($Fact.Contains('Status')) { $Fact['Status'] = $Catalog.RemovedStatus }
    if ($Fact.Contains('Detail')) { $Fact['Detail'] = $Catalog.RemovedText }
}

function Rename-ITResultKey {
    <#
    .SYNOPSIS
        Gives keys of dictionaries that hold a value to redact their new name, in the copy. Two keys that would become
        one are an error: one of the two values would be lost.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Changes the copy made here only.')]
    [CmdletBinding()]
    param([Parameter(Mandatory)] $InputObject, [Parameter(Mandatory)][System.Collections.Generic.Dictionary[string, string]] $Names)
    $pending = [System.Collections.Generic.Stack[object]]::new()
    $pending.Push($InputObject)
    while ($pending.Count) {
        $item = $pending.Pop()
        if ($item -is [System.Collections.IDictionary]) {
            $keys = [string[]]@($item.Keys)
            $change = $false
            foreach ($key in $keys) { if ($Names.ContainsKey($key)) { $change = $true }; $pending.Push($item[[object]$key]) }
            if (-not $change) { continue }
            $values = [object[]]@(foreach ($key in $keys) { , $item[[object]$key] })
            $item.Clear()
            for ($index = 0; $index -lt $keys.Count; $index++) { $item.Add($(if ($Names.ContainsKey($keys[$index])) { $Names[$keys[$index]] } else { $keys[$index] }), $values[$index]) }
        }
        elseif ($item -is [object[]]) { foreach ($child in $item) { $pending.Push($child) } }
    }
}
