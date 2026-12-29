function ConvertTo-ITPseudonymText {
    <#
    .SYNOPSIS
        Replaces, in one text, everything that names a person, a device or an organisation; or, with -Map.Check set,
        looks for what is left of it.
    .DESCRIPTION
        The text is all the different strings of a result, joined with U+FDD2, so each regular expression runs once over
        everything instead of once for every string, and each different value is worked out once.

        Order matters: secrets first (a token can hold anything), then values with a form of their own (addresses,
        SIDs, IDs), then the names learned on the way, then names that only the words around them give away. Every step
        leaves a mark that no later step can match.
    .OUTPUTS
        Nothing when checking: each leak is added to -Leaks as an object with Class and Index (the position in the text).
        Otherwise the text, with marks (Expand-ITPseudonymMark puts the tokens in).
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)][hashtable] $Map,
        [Parameter(Mandatory)][AllowEmptyString()][string] $Text,
        [System.Collections.Generic.List[object]] $Leaks
    )
    $catalog = $Map.Catalog
    foreach ($entry in $catalog.Patterns) {
        $regex = Get-ITPrivacyPatternRegex -Catalog $catalog -Entry $entry -TextLength $Text.Length
        $Text = Edit-ITPrivateText -Map $Map -Text $Text -Regex $regex -Class $entry.name -Leaks $Leaks
    }

    # Every host and address under a domain that is now known to be the organisation's.
    $domains = @($Map.Domains | Where-Object { $Text.IndexOf($_, [StringComparison]::OrdinalIgnoreCase) -ge 0 })
    if ($domains.Count) {
        $alternatives = @($domains | Sort-Object -Property Length -Descending | ForEach-Object { [regex]::Escape($_) }) -join '|'
        $regex = New-ITPrivacyRegex -Pattern "(?:(?<![A-Z0-9_-]|[A-Z0-9_-]\.)|(?<=%[0-9A-F]{2}))(?<value>(?:[A-Z0-9_-]{1,63}\.){0,8}(?:$alternatives))(?![A-Z0-9-])"
        $Text = Edit-ITPrivateText -Map $Map -Text $Text -Regex $regex -Class 'host' -Leaks $Leaks
    }

    # DOMAIN\name, for the domains known to hold accounts.
    $domains = @('AzureAD', 'MicrosoftAccount') + @($Map.NetBiosNames | Where-Object { $Text.IndexOf("$_\", [StringComparison]::OrdinalIgnoreCase) -ge 0 })
    $alternatives = @($domains | Sort-Object -Property Length -Descending | ForEach-Object { [regex]::Escape($_) }) -join '|'
    $regex = New-ITPrivacyRegex -Pattern "(?<![\\/A-Z0-9_.-])(?:$alternatives)\\{1,2}(?:Domain (?:Admins|Users|Computers|Guests|Controllers)|[^\\/:*?`"<>|\s,;'()\[\]\x00-\x1f\uFDD0-\uFDD2]+(?<!\.))"
    $Text = Edit-ITPrivateText -Map $Map -Text $Text -Regex $regex -Class 'user' -Leaks $Leaks

    foreach ($entry in $catalog.Labels) {
        $regex = Get-ITPrivacyPatternRegex -Catalog $catalog -Entry $entry -TextLength $Text.Length
        $Text = Edit-ITPrivateText -Map $Map -Text $Text -Regex $regex -Class $entry.class -Leaks $Leaks
    }

    $Text = Edit-ITKnownName -Map $Map -Text $Text -Leaks $Leaks

    # The domain in front of an account that is a token by now.
    $regex = New-ITPrivacyRegex -Pattern '(?<![\\/A-Z0-9_.-])(?<value>[A-Z0-9][A-Z0-9_-]{0,14})(?=\\{1,2}(?:\uFDD0[\uE000-\uE7FF]|user\d{4,}(?![A-Z0-9])))'
    $Text = Edit-ITPrivateText -Map $Map -Text $Text -Regex $regex -Class 'netbios' -Leaks $Leaks
    if (-not $Map.Check) { $Text }
}

function Edit-ITPrivateText {
    <#
    .SYNOPSIS
        Runs one regular expression over the text and puts the token of each value in its place.
    .DESCRIPTION
        The value is the group "value" when the expression has one, and the whole match otherwise. Each different value is
        worked out once. The loop is written out here because a script block for each match costs many times more.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)][hashtable] $Map,
        [Parameter(Mandatory)][AllowEmptyString()][string] $Text,
        [Parameter(Mandatory)][regex] $Regex,
        [Parameter(Mandatory)][string] $Class,
        [System.Collections.Generic.Dictionary[string, string]] $Replacements,
        [System.Collections.Generic.List[object]] $Leaks
    )
    $match = $Regex.Match($Text)
    if (-not $match.Success) { return $Text }
    $hasGroup = $Regex.GetGroupNames() -contains 'value'
    $answers = [System.Collections.Generic.Dictionary[string, string]]::new([System.StringComparer]::Ordinal)
    $check = $Map.Check
    $builder = $null
    if (-not $check) { $builder = New-Object System.Text.StringBuilder ($Text.Length + 1024) }
    $position = 0
    $answer = $null
    while ($match.Success) {
        $found = $(if ($hasGroup) { $match.Groups['value'] } else { $match })
        $value = $found.Value
        if (-not $answers.TryGetValue($value, [ref]$answer)) {
            $answer = $(if ($null -ne $Replacements) { Resolve-ITKnownName -Map $Map -Value $value -Replacements $Replacements }
                elseif ($Class -eq 'netbios') { Resolve-ITNetBiosValue -Map $Map -Value $value }
                else { Resolve-ITPrivateValue -Map $Map -Class $Class -Value $value })
            # A dictionary of strings holds an empty string for "stays": a value is never replaced by nothing.
            if ($null -eq $answer) { $answer = '' }
            $answers[$value] = $answer
        }
        if ($answer) {
            if ($check) { $Leaks.Add([pscustomobject]@{ Class = $Class; Index = $found.Index }) }
            else {
                $null = $builder.Append($Text, $position, $found.Index - $position).Append($answer)
                $position = $found.Index + $found.Length
            }
        }
        $match = $match.NextMatch()
    }
    if ($check -or $position -eq 0) { return $Text }
    $builder.Append($Text, $position, $Text.Length - $position).ToString()
}

function Resolve-ITKnownName {
    <#
    .SYNOPSIS
        The mark for a name that was looked for, or nothing when this is another word.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)][hashtable] $Map,
        [Parameter(Mandatory)][string] $Value,
        [Parameter(Mandatory)][System.Collections.Generic.Dictionary[string, string]] $Replacements
    )
    # Three capitals are an abbreviation (SAM, the accounts database) unless the name itself is written so.
    if ($Value.Length -le 3 -and $Value -ceq $Value.ToUpperInvariant() -and $Map.Known.ContainsKey($Value) -and $Map.Known[$Value].Value -cne $Value) { return }
    $Replacements[$Value]
}

function Edit-ITKnownName {
    <#
    .SYNOPSIS
        Replaces the names that are known by now wherever they stand in the text, in every form they are written in.
    .DESCRIPTION
        - A name of eight characters or more with a digit in it (a device, a serial number) is replaced inside other words
          too: DeviceHash_TESTSERIAL01.csv.
        - Another name is replaced as a whole word: no letter or digit before or after it.
        - A name that is also a common word is replaced only where the text says that it is a name
          (accountContexts in Data/Privacy.json).
        - A name cut off by "..." is replaced when at least five of its characters are there. The module cuts a value it
          quotes after 300 characters at most.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)][hashtable] $Map,
        [Parameter(Mandatory)][AllowEmptyString()][string] $Text,
        [System.Collections.Generic.List[object]] $Leaks
    )
    $ignoreCase = [System.StringComparer]::OrdinalIgnoreCase
    $marks = [System.Collections.Generic.Dictionary[string, string]]::new($ignoreCase)
    $anywhere = [System.Collections.Generic.List[string]]::new()
    $words = [System.Collections.Generic.List[string]]::new()
    $weak = [System.Collections.Generic.Dictionary[string, string]]::new($ignoreCase)
    $strong = [System.Collections.Generic.List[object]]::new()
    # A regular expression with two long texts that begin alike is nested as deep as they are alike, which can end the
    # process. So only a name of 64 characters or less is looked for with one.
    $longest = 64
    foreach ($known in $Map.Known.Values) {
        if (Test-ITWeakName -Map $Map -Known $known) {
            if ($known.Class -in 'user', 'person') { $weak[$known.Value] = $known.Mark }
            continue
        }
        $strong.Add($known)
        foreach ($form in Get-ITKnownForm -Known $known) {
            if ($marks.ContainsKey($form) -or $form.Length -lt 3 -or $Map.Allowed.Contains($form)) { continue }
            if ($form -cne $known.Value -and (Test-ITWeakName -Map $Map -Known ([pscustomobject]@{ Class = $known.Class; Value = $form }))) { continue }
            if ($Text.IndexOf($form, [StringComparison]::OrdinalIgnoreCase) -lt 0) { continue }
            if ($form.Length -gt $longest) { $Text = Edit-ITLongName -Map $Map -Text $Text -Name $form -Known $known -Leaks $Leaks; continue }
            $marks[$form] = $known.Mark
            if ($known.Class -notin 'user', 'person' -and $form.Length -ge 8 -and $form -match '\d') { $anywhere.Add($form) } else { $words.Add($form) }
        }
    }
    $join = { param($List) @($List | Where-Object { $_.Length -le $longest } | Sort-Object -Property @{ Expression = { $_.Length }; Descending = $true }, @{ Expression = { $_ } } | ForEach-Object { [regex]::Escape($_) }) -join '|' }
    if ($anywhere.Count) {
        $Text = Edit-ITPrivateText -Map $Map -Text $Text -Regex (New-ITPrivacyRegex -Pattern (& $join $anywhere)) -Class 'name' -Replacements $marks -Leaks $Leaks
    }
    if ($words.Count) {
        $pattern = '(?:(?<![\p{L}\p{N}])|(?<=%[0-9A-F]{2})|(?<=\\[nrt])|(?<=\\u[0-9A-F]{4}))(?:' + (& $join $words) + ')(?![\p{L}\p{N}])'
        $Text = Edit-ITPrivateText -Map $Map -Text $Text -Regex (New-ITPrivacyRegex -Pattern $pattern) -Class 'name' -Replacements $marks -Leaks $Leaks
    }

    if ($strong.Count) { $Text = Edit-ITCutName -Map $Map -Text $Text -Names $strong.ToArray() -Leaks $Leaks }

    $alternatives = & $join @($weak.Keys)
    if ($alternatives) {
        foreach ($context in $Map.Catalog.AccountContexts) {
            $regex = New-ITPrivacyRegex -Pattern "$($context.before)(?<value>$alternatives)$($context.after)"
            $Text = Edit-ITPrivateText -Map $Map -Text $Text -Regex $regex -Class 'user' -Replacements $weak -Leaks $Leaks
        }
    }
    $alternatives = & $join @($Map.SettingValues.Keys)
    if ($alternatives) {
        foreach ($context in $Map.Catalog.SettingContexts) {
            $regex = New-ITPrivacyRegex -Pattern "$($context.before)(?<value>$alternatives)$($context.after)"
            $Text = Edit-ITPrivateText -Map $Map -Text $Text -Regex $regex -Class 'setting' -Replacements $Map.SettingValues -Leaks $Leaks
        }
    }
    $alternatives = & $join @($Map.Organisations.Keys)
    if ($alternatives) {
        foreach ($context in $Map.Catalog.OrganisationContexts) {
            $regex = New-ITPrivacyRegex -Pattern "$($context.before)(?<value>$alternatives)$($context.after)"
            $Text = Edit-ITPrivateText -Map $Map -Text $Text -Regex $regex -Class 'organisation' -Replacements $Map.Organisations -Leaks $Leaks
        }
    }
    $Text
}

function Edit-ITCutName {
    <#
    .SYNOPSIS
        Replaces a known name that a note has cut off: the start of it, then "...".
    .DESCRIPTION
        Looks back from each "...", because the starts of one long value as alternatives of a regular expression would be
        nested hundreds deep. At least five characters must be there, and a common word is left alone.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)][hashtable] $Map,
        [Parameter(Mandatory)][string] $Text,
        [Parameter(Mandatory)][object[]] $Names,
        [System.Collections.Generic.List[object]] $Leaks
    )
    $ignoreCase = [StringComparison]::OrdinalIgnoreCase
    $candidates = @(foreach ($known in $Names) { if ($known.Value.Length -gt 5 -and $Text.IndexOf($known.Value.Substring(0, 5), $ignoreCase) -ge 0) { $known } })
    if (-not $candidates.Count) { return $Text }
    $builder = New-Object System.Text.StringBuilder
    $position = 0
    foreach ($end in [regex]::Matches($Text, '\.{3,}|\u2026')) {
        $start = [Math]::Max($position, $end.Index - 320)
        $before = $Text.Substring($start, $end.Index - $start)
        $before = $before.Substring($before.LastIndexOf([char]0xFDD2) + 1)
        $found = $null
        $length = 0
        foreach ($known in $candidates) {
            $at = $before.LastIndexOf($known.Value.Substring(0, 5), $ignoreCase)
            while ($at -ge 0) {
                $rest = $before.Substring($at)
                if ($rest.Length -gt $length -and $known.Value.StartsWith($rest, $ignoreCase) -and ($at -eq 0 -or -not [char]::IsLetterOrDigit($before[$at - 1])) -and
                    -not (Test-ITWeakName -Map $Map -Known ([pscustomobject]@{ Class = $known.Class; Value = $rest }))) { $found = $known; $length = $rest.Length }
                if ($at -eq 0 -or $rest.Length -ge $known.Value.Length) { break }
                # The next one to the left: its five characters end at most at the fourth of this one.
                $at = $before.LastIndexOf($known.Value.Substring(0, 5), $at + 3, $ignoreCase)
            }
        }
        if ($null -eq $found) { continue }
        if ($Map.Check) { $Leaks.Add([pscustomobject]@{ Class = $found.Class; Index = $end.Index - $length }); continue }
        $null = $builder.Append($Text, $position, $end.Index - $length - $position).Append($found.Mark)
        $position = $end.Index
    }
    if ($position -eq 0) { return $Text }
    $builder.Append($Text, $position, $Text.Length - $position).ToString()
}

function Edit-ITLongName {
    <#
    .SYNOPSIS
        Replaces one long known text wherever it stands as a whole, without a regular expression.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)][hashtable] $Map,
        [Parameter(Mandatory)][string] $Text,
        [Parameter(Mandatory)][string] $Name,
        [Parameter(Mandatory)] $Known,
        [System.Collections.Generic.List[object]] $Leaks
    )
    $builder = New-Object System.Text.StringBuilder
    $position = 0
    $at = $Text.IndexOf($Name, [StringComparison]::OrdinalIgnoreCase)
    while ($at -ge 0) {
        $end = $at + $Name.Length
        if (($at -eq 0 -or -not [char]::IsLetterOrDigit($Text[$at - 1])) -and ($end -ge $Text.Length -or -not [char]::IsLetterOrDigit($Text[$end]))) {
            if ($Map.Check) { $Leaks.Add([pscustomobject]@{ Class = $Known.Class; Index = $at }) }
            else { $null = $builder.Append($Text, $position, $at - $position).Append($Known.Mark); $position = $end }
        }
        $at = $(if ($end -lt $Text.Length) { $Text.IndexOf($Name, $end, [StringComparison]::OrdinalIgnoreCase) } else { -1 })
    }
    if ($position -eq 0) { return $Text }
    $builder.Append($Text, $position, $Text.Length - $position).ToString()
}
